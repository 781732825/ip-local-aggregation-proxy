// PostCSS is the bridge between Tailwind and Vite. Without this file Vite compiles
// the @tailwind directives as unknown at-rules and the console renders unstyled --
// silently, with no error.
export default {
  plugins: {
    tailwindcss: {},
    autoprefixer: {},
  },
}
