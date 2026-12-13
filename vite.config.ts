import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

const developmentOnlyCsp = {
  name: 'configlens-development-csp',
  apply: 'serve' as const,
  transformIndexHtml(html: string) {
    // Vite's dev client and React Refresh inject development-only inline code.
    // The production build keeps the strict policy authored in index.html.
    const relaxedDevPolicy = "default-src 'self'; connect-src 'self' ws://127.0.0.1:5173; img-src 'self' data: blob:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline' 'unsafe-eval'; worker-src 'self' blob:; font-src 'self' data:; object-src 'none'; base-uri 'self'; form-action 'self'";
    return html.replace(
      /<meta http-equiv="Content-Security-Policy"[^>]*>/i,
      `<meta http-equiv="Content-Security-Policy" content="${relaxedDevPolicy}" />`,
    );
  },
};

export default defineConfig({
  plugins: [react(), developmentOnlyCsp],
  base: './',
  worker: { format: 'es' },
  build: { target: 'es2022', sourcemap: true, assetsInlineLimit: 4096 },
  server: { host: '127.0.0.1', hmr: false },
});
