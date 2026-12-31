import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import '@fontsource-variable/inter/wght.css';
import './styles/tokens.css';
import './styles/base.css';
import './styles/layout.css';
import './styles/components.css';
import './styles/shell.css';
import './styles/devices.css';
import './styles/atlas.css';
import './styles/warden.css';
import './styles/bench.css';
import './styles/respond.css';
import './styles/deck.css';
import './styles/files.css';
import './styles/gate.css';
import './styles/settings.css';
import './styles/wire.css';
import './styles/strip.css';
import { ConfirmProvider } from './components/ConfirmContext';
import { ToastProvider } from './components/ToastContext';
import { App } from './App';

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <ToastProvider>
      <ConfirmProvider>
        <App />
      </ConfirmProvider>
    </ToastProvider>
  </StrictMode>,
);
