"""Phase 6 Step 4B — Local, Process-Isolated OCR Engine & Image Safety Validator.

Security and reliability invariants:
- Strictly local execution: never calls cloud OCR APIs or transmits image bytes over networks.
- Header-first Pillow validation blocks decompression bombs, invalid formats, mismatched
  extensions, zero-dimension/oversized pixel buffers, and re-encodes images as stripped
  clean PNGs inside managed temp directories before OCR touches any pixel data.
- Runs external OCR backends (`tesseract` primary when available, or offline Windows WinRT
  `Windows.Media.Ocr.OcrEngine` on Windows hosts lacking `tesseract.exe`) inside an isolated
  child OS process with hard timeouts and deterministic `proc.kill()` termination.
- Protects CPU/RAM using a dedicated `ConcurrencyGuard` released unconditionally in `finally`.
"""

from __future__ import annotations

import io
import os
from pathlib import Path
import shutil
import subprocess
import sys
import threading
import time
from typing import Any, Callable, Literal

from PIL import Image, ImageOps
from pydantic import BaseModel, Field

from app.core.logging_utils import get_bureau_logger
from app.core.rate_limit import ConcurrencyGuard, ocr_concurrency_guard
from app.core.security import sanitize_untrusted_text

logger = get_bureau_logger("jobguard.ocr")

MAX_IMAGE_WIDTH: int = 6000
MAX_IMAGE_HEIGHT: int = 6000
MAX_IMAGE_PIXELS: int = 20_000_000  # 20 MP hard header limit
MAX_OCR_NORMALIZED_EDGE: int = 3000
DEFAULT_OCR_TIMEOUT_SECONDS: float = 10.0
DEFAULT_OCR_MAX_CONCURRENT: int = 4
MAX_OCR_OUTPUT_BYTES: int = 256 * 1024  # 256 KiB stdout ceiling from child process

# Configure Pillow library ceiling defensively too.
Image.MAX_IMAGE_PIXELS = MAX_IMAGE_PIXELS

_EXT_TO_PIL_FORMAT: dict[str, str] = {
    ".png": "PNG",
    ".jpg": "JPEG",
    ".jpeg": "JPEG",
    ".webp": "WEBP",
}

_OCR_COMMON_ENV_KEYS: tuple[str, ...] = (
    "PATH",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TMP",
    "TEMP",
    "TMPDIR",
)
_TESSERACT_EXTRA_ENV_KEYS: tuple[str, ...] = (
    "TESSDATA_PREFIX",
    "OMP_THREAD_LIMIT",
)
_WINDOWS_OCR_EXTRA_ENV_KEYS: tuple[str, ...] = (
    "SystemRoot",
    "WINDIR",
    "SystemDrive",
    "COMSPEC",
    "PATHEXT",
    "USERPROFILE",
    "LOCALAPPDATA",
    "APPDATA",
    "ProgramData",
    "PSModulePath",
)


def build_minimal_ocr_env(
    engine_name: str,
    *,
    png_path: Path | None = None,
) -> dict[str, str]:
    """Return a least-privilege allowlisted subprocess environment for local OCR execution."""
    allowed_keys: list[str] = list(_OCR_COMMON_ENV_KEYS)
    if engine_name == "tesseract":
        allowed_keys.extend(_TESSERACT_EXTRA_ENV_KEYS)
    elif engine_name == "windows_ocr":
        allowed_keys.extend(_WINDOWS_OCR_EXTRA_ENV_KEYS)

    env: dict[str, str] = {}
    seen_upper: set[str] = set()
    for key in allowed_keys:
        upper = key.upper()
        if upper in seen_upper:
            continue
        val = os.environ.get(key)
        if val is not None:
            env[key] = val
            seen_upper.add(upper)

    if engine_name == "windows_ocr" and png_path is not None:
        env["JG_OCR_IMAGE_PATH"] = str(png_path)
    return env

_WINDOWS_OCR_PS_SCRIPT = r"""
Add-Type -AssemblyName System.Runtime.WindowsRuntime
$null = [Windows.Storage.StorageFile, Windows.Storage, ContentType=WindowsRuntime]
$null = [Windows.Graphics.Imaging.BitmapDecoder, Windows.Graphics, ContentType=WindowsRuntime]
$null = [Windows.Media.Ocr.OcrEngine, Windows.Foundation.UniversalApiContract, ContentType=WindowsRuntime]
$asTaskGeneric = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {
    $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1'
})[0]
function AwaitOp($op, $type) {
    $m = $asTaskGeneric.MakeGenericMethod($type)
    $t = $m.Invoke($null, @($op))
    $t.Wait()
    return $t.Result
}
$imgPath = $env:JG_OCR_IMAGE_PATH
if (-not $imgPath -or -not (Test-Path -LiteralPath $imgPath)) {
    throw "Missing OCR input image path."
}
$file = AwaitOp ([Windows.Storage.StorageFile]::GetFileFromPathAsync($imgPath)) ([Windows.Storage.StorageFile])
$stream = AwaitOp ($file.OpenAsync([Windows.Storage.FileAccessMode]::Read)) ([Windows.Storage.Streams.IRandomAccessStream])
try {
    $dec = AwaitOp ([Windows.Graphics.Imaging.BitmapDecoder]::CreateAsync($stream)) ([Windows.Graphics.Imaging.BitmapDecoder])
    $bmp = AwaitOp ($dec.GetSoftwareBitmapAsync()) ([Windows.Graphics.Imaging.SoftwareBitmap])
    $eng = [Windows.Media.Ocr.OcrEngine]::TryCreateFromUserProfileLanguages()
    if (-not $eng) {
        $eng = [Windows.Media.Ocr.OcrEngine]::TryCreateFromLanguage([Windows.Globalization.Language]::new('en-US'))
    }
    if (-not $eng) {
        throw "No Windows OCR recognizer language is installed on this host."
    }
    $res = AwaitOp ($eng.RecognizeAsync($bmp)) ([Windows.Media.Ocr.OcrResult])
    [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
    Write-Output $res.Text
} finally {
    $stream.Dispose()
}
"""


class OCRTimeoutError(Exception):
    """Raised when an isolated OCR child process exceeds its hard execution deadline."""


class OCRResult(BaseModel):
    """Structured outcome from a single isolated OCR invocation."""

    status: Literal[
        "ok",
        "no_text",
        "rejected",
        "malformed",
        "timed_out",
        "resource_limited",
        "engine_unavailable",
        "failed",
    ]
    text: str = ""
    engine: str = "none"
    warnings: list[str] = Field(default_factory=list)
    error_reason: str | None = None


def find_tesseract_executable(configured_cmd: str = "") -> str | None:
    """Locate a local Tesseract OCR executable without invoking any shell."""
    candidates: list[str] = []
    if configured_cmd and configured_cmd.strip():
        candidates.append(configured_cmd.strip())
    which_cmd = shutil.which("tesseract")
    if which_cmd:
        candidates.append(which_cmd)
    if sys.platform == "win32":
        candidates.extend(
            [
                r"C:\Program Files\Tesseract-OCR\tesseract.exe",
                r"C:\Program Files (x86)\Tesseract-OCR\tesseract.exe",
            ]
        )

    for candidate in candidates:
        p = Path(candidate)
        if p.is_file():
            return str(p)
        resolved = shutil.which(candidate)
        if resolved and Path(resolved).is_file():
            return resolved
    return None


def validate_and_normalize_image_sync(
    content: bytes,
    *,
    expected_ext: str,
    dest_png_path: Path,
    max_width: int = MAX_IMAGE_WIDTH,
    max_height: int = MAX_IMAGE_HEIGHT,
    max_pixels: int = MAX_IMAGE_PIXELS,
    max_normalized_edge: int = MAX_OCR_NORMALIZED_EDGE,
) -> tuple[bool, str, dict[str, Any], str | None]:
    """Validate format, dimensions, pixel budget, and integrity; write stripped clean PNG."""
    expected_format = _EXT_TO_PIL_FORMAT.get(expected_ext.lower())
    if expected_format is None:
        return False, "rejected", {}, f"Unsupported image extension '{expected_ext}'."

    try:
        with Image.open(io.BytesIO(content)) as header_img:
            actual_format = (header_img.format or "").upper()
            width, height = header_img.size
    except Image.DecompressionBombError:
        return (
            False,
            "rejected",
            {},
            "Image pixel count exceeds decompression-bomb safety ceiling.",
        )
    except Exception as exc:
        return (
            False,
            "malformed",
            {},
            f"Uploaded image header is malformed or corrupted ({type(exc).__name__}).",
        )

    if actual_format != expected_format:
        return (
            False,
            "rejected",
            {},
            f"Image container format '{actual_format or 'unknown'}' does not match expected '{expected_format}'.",
        )

    if width <= 0 or height <= 0:
        return False, "malformed", {}, "Image dimensions must be positive."

    pixel_count = width * height
    if width > max_width or height > max_height or pixel_count > max_pixels:
        return (
            False,
            "rejected",
            {"width": width, "height": height, "pixel_count": pixel_count},
            f"Image dimensions ({width}x{height}) exceed safety bounds ({max_width}x{max_height}, max {max_pixels:,} pixels).",
        )

    # Pass 1: verify encoded stream integrity before loading full pixel buffers.
    try:
        with Image.open(io.BytesIO(content)) as verify_img:
            verify_img.verify()
    except Image.DecompressionBombError:
        return (
            False,
            "rejected",
            {},
            "Image decompression aborted due to pixel safety ceiling.",
        )
    except Exception as exc:
        return (
            False,
            "malformed",
            {},
            f"Uploaded image bitstream failed verification ({type(exc).__name__}).",
        )

    # Pass 2: decode safely, normalize EXIF orientation, clamp size, and strip metadata via clean PNG re-encode.
    try:
        with Image.open(io.BytesIO(content)) as decode_img:
            transposed = ImageOps.exif_transpose(decode_img)
            rgb = transposed.convert("RGB")
            if max(rgb.size) > max_normalized_edge:
                rgb.thumbnail((max_normalized_edge, max_normalized_edge), Image.Resampling.LANCZOS)
            norm_w, norm_h = rgb.size
            # Write clean stripped RGB PNG without EXIF/XMP/ICC/text chunks.
            rgb.save(dest_png_path, format="PNG", optimize=False)
    except Image.DecompressionBombError:
        return (
            False,
            "rejected",
            {},
            "Image exceeded pixel safety limit during decode.",
        )
    except Exception as exc:
        return (
            False,
            "malformed",
            {},
            f"Failed decoding image pixel stream cleanly ({type(exc).__name__}).",
        )

    meta = {
        "width": width,
        "height": height,
        "pixel_count": pixel_count,
        "image_format": actual_format,
        "ocr_normalized_width": norm_w,
        "ocr_normalized_height": norm_h,
    }
    return True, "ok", meta, None


def _run_subprocess_cancellable(
    cmd: list[str],
    *,
    env: dict[str, str],
    timeout_seconds: float,
    cancel_event: threading.Event | None = None,
) -> tuple[int, str, str]:
    """Execute an external OCR child process with cooperative cancellation and hard kill on timeout."""
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        stdin=subprocess.DEVNULL,
        env=env,
        shell=False,
    )

    out_chunks: list[bytes] = []
    err_chunks: list[bytes] = []

    def _drain_stream(stream: Any, target: list[bytes], limit: int) -> None:
        if stream is None:
            return
        total = 0
        try:
            while total < limit:
                chunk = stream.read(min(16_384, limit - total))
                if not chunk:
                    break
                target.append(chunk)
                total += len(chunk)
        except Exception:
            pass
        finally:
            try:
                stream.close()
            except Exception:
                pass

    t_out = threading.Thread(
        target=_drain_stream,
        args=(proc.stdout, out_chunks, MAX_OCR_OUTPUT_BYTES),
        daemon=True,
    )
    t_err = threading.Thread(
        target=_drain_stream,
        args=(proc.stderr, err_chunks, 16_384),
        daemon=True,
    )
    t_out.start()
    t_err.start()

    deadline = time.monotonic() + max(0.05, timeout_seconds)
    timed_out = False

    try:
        while True:
            rc = proc.poll()
            if rc is not None:
                break
            if cancel_event is not None and cancel_event.is_set():
                timed_out = True
                break
            if time.monotonic() >= deadline:
                timed_out = True
                break
            time.sleep(0.02)
    finally:
        if timed_out or proc.poll() is None:
            try:
                proc.kill()
            except OSError:
                pass
            try:
                proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                pass
        t_out.join(timeout=1.0)
        t_err.join(timeout=1.0)

    if timed_out:
        raise OCRTimeoutError("OCR child process exceeded timeout and was terminated.")

    stdout_str = b"".join(out_chunks).decode("utf-8", errors="replace")
    stderr_str = b"".join(err_chunks).decode("utf-8", errors="replace")
    return int(proc.returncode or 0), stdout_str, stderr_str


class LocalOCRService:
    """Process-isolated local OCR engine coordinator with concurrency and timeout safety."""

    def __init__(
        self,
        *,
        preferred_engine: str = "auto",
        tesseract_cmd: str = "",
        timeout_seconds: float = DEFAULT_OCR_TIMEOUT_SECONDS,
        max_concurrent: int = DEFAULT_OCR_MAX_CONCURRENT,
        concurrency_guard: ConcurrencyGuard | None = None,
        runner: Callable[..., tuple[int, str, str]] = _run_subprocess_cancellable,
    ) -> None:
        self.preferred_engine = (preferred_engine or "auto").strip().lower()
        self.tesseract_cmd = tesseract_cmd
        self.timeout_seconds = max(0.05, timeout_seconds)
        self.max_concurrent = max(1, max_concurrent)
        self._concurrency_guard = concurrency_guard or ocr_concurrency_guard
        self._runner = runner

    def resolve_engine(self) -> tuple[str, str | None]:
        """Return `(engine_name, executable_path)` for the active local host."""
        pref = self.preferred_engine
        tess_path = find_tesseract_executable(self.tesseract_cmd)
        ps_path = shutil.which("powershell") if sys.platform == "win32" else None

        if pref == "tesseract":
            return ("tesseract", tess_path) if tess_path else ("none", None)
        if pref == "windows_ocr":
            return ("windows_ocr", ps_path) if ps_path else ("none", None)

        # Auto: prefer Tesseract when installed (Render/Linux + Tesseract setups), else Windows offline WinRT OCR.
        if tess_path:
            return "tesseract", tess_path
        if ps_path:
            return "windows_ocr", ps_path
        return "none", None

    def ocr_png_file_sync(
        self,
        png_path: Path,
        *,
        timeout_seconds: float | None = None,
        max_chars: int = 25_000,
        cancel_event: threading.Event | None = None,
    ) -> OCRResult:
        """Run OCR on a pre-validated local PNG file inside an isolated subprocess."""
        if not self._concurrency_guard.acquire(self.max_concurrent):
            return OCRResult(
                status="resource_limited",
                engine="none",
                warnings=[
                    "OCR worker pool is currently busy handling concurrent documents. Please retry shortly."
                ],
                error_reason="ocr_concurrency_limit",
            )

        try:
            engine_name, exe_path = self.resolve_engine()
            if engine_name == "none" or not exe_path:
                return OCRResult(
                    status="engine_unavailable",
                    engine="none",
                    warnings=[
                        "No local OCR engine binary (tesseract or Windows WinRT OCR) is available on this host."
                    ],
                    error_reason="ocr_engine_unavailable",
                )

            effective_timeout = max(0.05, timeout_seconds or self.timeout_seconds)
            proc_env = build_minimal_ocr_env(engine_name, png_path=png_path)
            if engine_name == "tesseract":
                cmd = [
                    exe_path,
                    str(png_path),
                    "stdout",
                    "-l",
                    "eng",
                    "--psm",
                    "6",
                ]
            else:
                cmd = [
                    exe_path,
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    _WINDOWS_OCR_PS_SCRIPT,
                ]

            try:
                rc, stdout_text, _stderr_text = self._runner(
                    cmd,
                    env=proc_env,
                    timeout_seconds=effective_timeout,
                    cancel_event=cancel_event,
                )
            except OCRTimeoutError:
                logger.warning(
                    "ocr_timeout engine=%s timeout=%.2f",
                    engine_name,
                    effective_timeout,
                )
                return OCRResult(
                    status="timed_out",
                    engine=engine_name,
                    warnings=[
                        f"Local OCR process exceeded {effective_timeout:.1f}s timeout and was terminated."
                    ],
                    error_reason="ocr_timeout",
                )
            except Exception as exc:
                logger.warning("ocr_process_error engine=%s type=%s", engine_name, type(exc).__name__)
                return OCRResult(
                    status="failed",
                    engine=engine_name,
                    warnings=["Local OCR engine failed while inspecting image."],
                    error_reason=f"ocr_exec_error:{type(exc).__name__}",
                )

            if rc != 0:
                logger.warning("ocr_nonzero_exit engine=%s rc=%d", engine_name, rc)
                return OCRResult(
                    status="failed",
                    engine=engine_name,
                    warnings=[f"Local OCR engine returned error status ({rc})."],
                    error_reason=f"ocr_exit_{rc}",
                )

            cleaned = sanitize_untrusted_text(stdout_text, max_length=max_chars)
            if not cleaned:
                return OCRResult(
                    status="no_text",
                    engine=engine_name,
                    text="",
                    warnings=["OCR completed but detected no readable text in the image."],
                )

            return OCRResult(
                status="ok",
                engine=engine_name,
                text=cleaned,
            )
        finally:
            self._concurrency_guard.release()
