import './styles/tokens.css';
import { hydrateStaticHub } from './hydrate';
import { mountDevApp } from './dev-mount';

const root = document.getElementById('root');
if (import.meta.env.DEV && root && root.innerHTML.includes('<!--app-html-->')) {
  mountDevApp(root);
} else {
  hydrateStaticHub(document);
}
