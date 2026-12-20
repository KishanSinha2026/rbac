/** @type {import('tailwindcss').Config} */
export default {
  darkMode: 'class',
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: { extend: { fontFamily: { sans: ['Inter', 'sans-serif'] }, colors: { navy: '#10233F', royal: '#2563EB', cyan: '#06B6D4' } } },
  plugins: []
}
