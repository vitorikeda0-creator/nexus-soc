/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,ts,jsx,tsx}'],
  theme: {
    extend: {
      fontFamily: {
        sans: ['Inter', 'system-ui', '-apple-system', 'BlinkMacSystemFont', 'sans-serif'],
        mono: ['JetBrains Mono', 'ui-monospace', 'SFMono-Regular', 'monospace'],
      },
      colors: {
        soc: {
          bg: '#080c0a',
          sidebar: '#0a0f0d',
          surface: '#101614',
          elevated: '#151d1a',
          border: '#1d2823',
          'border-subtle': '#17201c',
          emerald: '#10b981',
        },
      },
    },
  },
  plugins: [],
};

