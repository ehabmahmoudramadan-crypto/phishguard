import React from 'react'
import { createRoot } from 'react-dom/client'
import App from './App'
import './styles.css'

// Animations are an enhancement: only hide-and-reveal when motion is allowed and
// the browser can run it. Without this class everything renders in its final
// state on the first paint.
if (!window.matchMedia?.('(prefers-reduced-motion: reduce)').matches) {
  document.documentElement.classList.add('motion')
}

createRoot(document.getElementById('root') as HTMLElement).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>,
)
