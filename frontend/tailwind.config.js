/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,ts,jsx,tsx}'],
  theme: {
    extend: {
      colors: {
        // Core Vintage Investigative Bureau Palette
        parchment: {
          DEFAULT: '#F2E8D5',
          deep: '#E9DDC5',
          aged: '#DFCFAF',
          ivory: '#FAF5EA',
        },
        olive: {
          DEFAULT: '#343B2B',
          dark: '#262B1F',
          muted: '#4A523F',
        },
        forest: {
          DEFAULT: '#354A38',
          deep: '#273829',
          tint: '#E2EAE3',
        },
        ink: {
          DEFAULT: '#25241F',
          secondary: '#4B483E',
          muted: '#6E695B',
        },
        burgundy: {
          DEFAULT: '#783D3D',
          dark: '#5C2C2C',
          tint: '#F3E3E2',
        },
        brass: {
          DEFAULT: '#AD925C',
          dark: '#8C7242',
          light: '#D4BF8E',
          tint: '#F7EFE0',
        },
        amberwarn: {
          DEFAULT: '#9A6B2F',
          tint: '#F5EAD6',
        },
        rule: {
          DEFAULT: '#CBBFA6',
          strong: '#9E9074',
        },
      },
      fontFamily: {
        serif: ['"Playfair Display"', '"Cormorant Garamond"', 'Georgia', 'serif'],
        editorial: ['"Cormorant Garamond"', '"Playfair Display"', 'Georgia', 'serif'],
        sans: ['"DM Sans"', 'system-ui', '-apple-system', 'sans-serif'],
        mono: ['"IBM Plex Mono"', 'ui-monospace', 'SFMono-Regular', 'monospace'],
      },
      boxShadow: {
        dossier: '0 2px 0 #CBBFA6, 0 8px 24px -8px rgba(37, 36, 31, 0.14)',
        card: '0 1px 0 #CBBFA6, 0 4px 12px -4px rgba(37, 36, 31, 0.1)',
        stamp: 'inset 0 0 0 1px currentColor',
      },
      borderRadius: {
        dossier: '4px',
        folder: '6px',
      },
    },
  },
  plugins: [],
};
