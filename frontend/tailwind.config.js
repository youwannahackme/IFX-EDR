/** @type {import('tailwindcss').Config} */
export default {
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  darkMode: 'class',
  theme: {
    extend: {
      colors: {
        cyber: {
          950: '#020617', // slate-950 base
          900: '#0f172a', // slate-900 surface
          800: '#1e293b', // slate-800 border
          700: '#334155',
          neon: {
            emerald: '#10b981',
            amber: '#f59e0b',
            rose: '#e11d48',
            cyan: '#06b6d4',
            violet: '#8b5cf6'
          }
        }
      },
      fontFamily: {
        mono: ['JetBrains Mono', 'Fira Code', 'Consolas', 'monospace']
      }
    },
  },
  plugins: [],
}
