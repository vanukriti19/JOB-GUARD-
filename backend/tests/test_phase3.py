from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock

from fastapi.testclient import TestClient
import jwt
import pytest

from app.api.routes import account as account_routes
from app.api.routes import storage as storage_routes
from app.core.auth import AuthenticatedUser, get_current_user, verify_supabase_token
from app.core.config import Settings, get_settings
from app.core.file_validation import sanitize_filename, validate_upload_payload
from app.main import app
from app.services.supabase_admin import SupabaseAdminService

TEST_JWT_SECRET = "test-only-hs256-signing-secret-do-not-use-in-prod-32bytes"


def make_hs256_token(sub: str = "user-123", email: str = "alice@example.com", expired: bool = False) -> str:
    now = datetime.now(timezone.utc)
    exp = now - timedelta(minutes=5) if expired else now + timedelta(minutes=30)
    return jwt.encode(
        {
            "sub": sub,
            "email": email,
            "role": "authenticated",
            "aud": "authenticated",
            "iat": int(now.timestamp()),
            "exp": int(exp.timestamp()),
        },
        TEST_JWT_SECRET,
        algorithm="HS256",
    )


def test_protected_endpoints_reject_missing_bearer():
    client = TestClient(app)
    assert client.get("/api/account/me").status_code == 401
    assert client.get("/api/account/export").status_code == 401
    assert client.request("DELETE", "/api/account/me", json={"confirm": "DELETE"}).status_code == 401
    assert client.get("/api/files/file-1/signed-url").status_code == 401
    assert client.delete("/api/files/file-1").status_code == 401
    assert client.delete("/api/analyses/ana-1").status_code == 401


@pytest.mark.anyio
async def test_hs256_jwt_verification_accepts_valid_and_rejects_bad():
    settings = Settings(
        SUPABASE_URL="https://example.supabase.co",
        SUPABASE_ANON_KEY="anon-placeholder",
        SUPABASE_JWT_SECRET=TEST_JWT_SECRET,
    )
    good = make_hs256_token()
    user = await verify_supabase_token(good, settings)
    assert user.id == "user-123"
    assert user.email == "alice@example.com"

    expired = make_hs256_token(expired=True)
    with pytest.raises(Exception) as exc_info:
        await verify_supabase_token(expired, settings)
    assert getattr(exc_info.value, "status_code", None) == 401


def test_file_validation_blocks_spoofed_and_oversized_files():
    assert sanitize_filename("../../evil/..\\offer.pdf") == "offer.pdf"

    safe_name, mime, sha = validate_upload_payload(
        filename="offer.pdf",
        mime_type="application/pdf",
        content=b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\n",
        max_size_mb=10,
    )
    assert safe_name == "offer.pdf"
    assert mime == "application/pdf"
    assert len(sha) == 64

    # Spoofed executable disguised as PDF
    with pytest.raises(Exception) as spoof_exc:
        validate_upload_payload("malware.pdf", "application/pdf", b"MZ\x90\x00fake")
    assert getattr(spoof_exc.value, "status_code", None) == 400

    # Disallowed extension
    with pytest.raises(Exception) as ext_exc:
        validate_upload_payload("script.js", "application/javascript", b"alert(1)")
    assert getattr(ext_exc.value, "status_code", None) == 400

    # Oversized file (> 1 MB limit passed to helper)
    with pytest.raises(Exception) as size_exc:
        validate_upload_payload("big.txt", "text/plain", b"a" * (2 * 1024 * 1024), max_size_mb=1)
    assert getattr(size_exc.value, "status_code", None) == 413


def test_account_export_and_deletion_flow_with_mocked_admin():
    mock_admin = MagicMock()
    mock_admin.export_user_data.return_value = {
        "account": {"id": "user-123", "email": "alice@example.com"},
        "analyses": [],
    }
    mock_admin.delete_user_account.return_value = {"deleted": True, "files_removed": 2}
    mock_admin.delete_user_analysis.return_value = {"deleted": True, "analysis_id": "a1", "files_removed": 1}

    app.dependency_overrides[get_current_user] = lambda: AuthenticatedUser(
        id="user-123", email="alice@example.com"
    )
    app.dependency_overrides[account_routes.get_supabase_admin] = lambda: mock_admin
    try:
        client = TestClient(app)

        me = client.get("/api/account/me")
        assert me.status_code == 200
        assert me.json()["id"] == "user-123"

        exp = client.get("/api/account/export")
        assert exp.status_code == 200
        mock_admin.export_user_data.assert_called_once_with(
            user_id="user-123", email="alice@example.com"
        )

        # Wrong confirm rejected
        bad_del = client.request("DELETE", "/api/account/me", json={"confirm": "NOPE"})
        assert bad_del.status_code == 400

        good_del = client.request("DELETE", "/api/account/me", json={"confirm": "DELETE"})
        assert good_del.status_code == 200
        assert good_del.json()["files_removed"] == 2

        ana_del = client.delete("/api/analyses/a1")
        assert ana_del.status_code == 200
        mock_admin.delete_user_analysis.assert_called_once_with(user_id="user-123", analysis_id="a1")
    finally:
        app.dependency_overrides.clear()


def test_storage_upload_and_signed_url_with_mocked_admin():
    mock_admin = MagicMock()
    mock_admin.upload_private_file.return_value = {
        "id": "file-abc",
        "original_filename": "letter.pdf",
        "storage_path": "user-123/uuid-letter.pdf",
    }
    mock_admin.create_signed_download_url.return_value = {
        "file_id": "file-abc",
        "signed_url": "https://example.supabase.co/storage/v1/object/sign/...",
        "expires_in": 60,
    }

    app.dependency_overrides[get_current_user] = lambda: AuthenticatedUser(
        id="user-123", email="alice@example.com"
    )
    app.dependency_overrides[storage_routes.get_supabase_admin] = lambda: mock_admin
    app.dependency_overrides[get_settings] = lambda: Settings(MAX_UPLOAD_SIZE_MB=10)
    try:
        client = TestClient(app)
        resp = client.post(
            "/api/files/upload",
            files={"file": ("letter.pdf", b"%PDF-1.7\n%test", "application/pdf")},
            data={"retained": "true"},
        )
        assert resp.status_code == 200
        assert resp.json()["file"]["id"] == "file-abc"

        signed = client.get("/api/files/file-abc/signed-url")
        assert signed.status_code == 200
        mock_admin.create_signed_download_url.assert_called_once_with(
            user_id="user-123", file_id="file-abc", expires_in=60
        )
    finally:
        app.dependency_overrides.clear()


def test_storage_prefix_ownership_guard_blocks_cross_user_paths():
    settings = Settings(
        SUPABASE_URL="https://example.supabase.co",
        SUPABASE_SERVICE_ROLE_KEY="service-role-test",
    )
    svc = SupabaseAdminService(settings)
    fake_client = MagicMock()
    fake_client.table.return_value.select.return_value.eq.return_value.eq.return_value.limit.return_value.execute.return_value.data = [
        {
            "id": "file-1",
            "user_id": "user-a",
            "bucket_id": "investigation-uploads",
            "storage_path": "user-b/other-secret.pdf",
            "original_filename": "other-secret.pdf",
            "mime_type": "application/pdf",
        }
    ]
    svc._client = fake_client

    with pytest.raises(Exception) as sign_exc:
        svc.create_signed_download_url(user_id="user-a", file_id="file-1")
    assert getattr(sign_exc.value, "status_code", None) == 403

    with pytest.raises(Exception) as del_exc:
        svc.delete_user_file(user_id="user-a", file_id="file-1")
    assert getattr(del_exc.value, "status_code", None) == 403


def test_legacy_storage_upload_enforces_streaming_size_auth_and_ownership():
    mock_admin = MagicMock()
    mock_admin.upload_private_file.return_value = {
        "id": "file-owned-1",
        "original_filename": "offer.pdf",
        "storage_path": "user-123/uuid-offer.pdf",
    }

    client = TestClient(app)

    # 1. Missing authentication -> 401 before upload
    app.dependency_overrides.clear()
    unauth = client.post(
        "/api/files/upload",
        files={"file": ("offer.pdf", b"%PDF-1.7\n%test", "application/pdf")},
    )
    assert unauth.status_code == 401

    app.dependency_overrides[get_current_user] = lambda: AuthenticatedUser(
        id="user-123", email="alice@example.com"
    )
    app.dependency_overrides[storage_routes.get_supabase_admin] = lambda: mock_admin
    app.dependency_overrides[get_settings] = lambda: Settings(MAX_UPLOAD_SIZE_MB=1)
    try:
        # 2. Oversized file (> 1 MB) stops in bounded chunk reader with 413 before storage
        oversized = b"%PDF-1.7\n" + (b"A" * (1024 * 1024 + 128))
        too_big = client.post(
            "/api/files/upload",
            files={"file": ("huge.pdf", oversized, "application/pdf")},
            data={"retained": "true"},
        )
        assert too_big.status_code == 413
        mock_admin.upload_private_file.assert_not_called()

        # 3. Magic-byte / MIME validation rejects fake PDF before storage
        spoofed = client.post(
            "/api/files/upload",
            files={"file": ("fake.pdf", b"MZ\x90\x00not-a-pdf", "application/pdf")},
            data={"retained": "true"},
        )
        assert spoofed.status_code == 400
        mock_admin.upload_private_file.assert_not_called()

        # 4. Valid upload passes analysis_id cleanly to SupabaseAdminService
        ok = client.post(
            "/api/files/upload",
            files={"file": ("offer.pdf", b"%PDF-1.7\n%valid", "application/pdf")},
            data={"retained": "true", "analysis_id": "11111111-1111-1111-1111-111111111111"},
        )
        assert ok.status_code == 200
        assert mock_admin.upload_private_file.call_args.kwargs["analysis_id"] == "11111111-1111-1111-1111-111111111111"
    finally:
        app.dependency_overrides.clear()

    # 5. Direct SupabaseAdminService ownership check rejects foreign or missing analysis_id BEFORE Storage upload
    svc = SupabaseAdminService(
        Settings(
            SUPABASE_URL="https://example.supabase.co",
            SUPABASE_SERVICE_ROLE_KEY="service-role-test",
        )
    )
    fake_client = MagicMock()
    bucket_mock = MagicMock()
    fake_client.storage.from_.return_value = bucket_mock
    svc._client = fake_client

    # Foreign analysis owner -> 403 and zero storage upload/DB insert
    fake_client.table.return_value.select.return_value.eq.return_value.limit.return_value.execute.return_value.data = [
        {"id": "ana-foreign", "user_id": "other-user-999"}
    ]
    with pytest.raises(Exception) as foreign_exc:
        svc.upload_private_file(
            user_id="user-123",
            safe_filename="offer.pdf",
            mime_type="application/pdf",
            content=b"%PDF-1.7\n%valid",
            sha256_hash="a" * 64,
            retained=True,
            analysis_id="ana-foreign",
        )
    assert getattr(foreign_exc.value, "status_code", None) == 403
    bucket_mock.upload.assert_not_called()
    fake_client.table.return_value.insert.assert_not_called()

    # Missing analysis -> 404 and zero storage upload
    fake_client.table.return_value.select.return_value.eq.return_value.limit.return_value.execute.return_value.data = []
    with pytest.raises(Exception) as missing_exc:
        svc.upload_private_file(
            user_id="user-123",
            safe_filename="offer.pdf",
            mime_type="application/pdf",
            content=b"%PDF-1.7\n%valid",
            sha256_hash="a" * 64,
            retained=True,
            analysis_id="ana-missing",
        )
    assert getattr(missing_exc.value, "status_code", None) == 404
    bucket_mock.upload.assert_not_called()

    # Matching owner -> succeeds and uploads under user-scoped prefix
    fake_client.table.return_value.select.return_value.eq.return_value.limit.return_value.execute.return_value.data = [
        {"id": "ana-owned", "user_id": "user-123"}
    ]
    fake_client.table.return_value.insert.return_value.execute.return_value.data = [
        {
            "id": "file-new-1",
            "user_id": "user-123",
            "analysis_id": "ana-owned",
            "original_filename": "offer.pdf",
            "storage_path": "user-123/uuid-offer.pdf",
            "retained": True,
        }
    ]
    created = svc.upload_private_file(
        user_id="user-123",
        safe_filename="offer.pdf",
        mime_type="application/pdf",
        content=b"%PDF-1.7\n%valid",
        sha256_hash="a" * 64,
        retained=True,
        analysis_id="ana-owned",
    )
    assert created["id"] == "file-new-1"
    bucket_mock.upload.assert_called_once()
