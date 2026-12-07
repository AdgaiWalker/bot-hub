import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { App } from './App';
import { parseRouteFromPathname } from './catalog';

export function mountDevApp(container: HTMLElement): void {
  const route = parseRouteFromPathname(window.location.pathname);
  createRoot(container).render(
    <StrictMode>
      <App route={route} />
    </StrictMode>,
  );
}
