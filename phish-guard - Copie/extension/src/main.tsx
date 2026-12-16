import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import './index.css'
import App from './App.tsx'

// Fenêtre ouverte par le clic droit : on utilise toute sa largeur
if (window.location.search) document.body.style.width = 'auto'

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <App />
  </StrictMode>,
)
