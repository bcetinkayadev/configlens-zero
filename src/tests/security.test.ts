import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

describe('zero-upload deployment boundary', () => {
  it('ships a restrictive production Content Security Policy', () => {
    const html = readFileSync('index.html', 'utf8');
    expect(html).toContain("default-src 'self'");
    expect(html).toContain("connect-src 'none'");
    expect(html).toContain("img-src 'self' data: blob:");
    expect(html).toContain("style-src 'self' 'unsafe-inline'");
    expect(html).toContain("script-src 'self'");
    expect(html).toContain("worker-src 'self' blob:");
    expect(html).toContain("object-src 'none'");
  });

  it('limits the service worker cache to same-origin app assets and navigations', () => {
    const worker = readFileSync('public/sw.js', 'utf8');
    expect(worker).toContain("request.method !== 'GET'");
    expect(worker).toContain('url.origin !== self.location.origin');
    expect(worker).toContain('STATIC_DESTINATIONS');
    expect(worker).toContain('if (!isNavigation && !isStaticAsset) return;');
  });

  it('does not add backend, telemetry or analytics runtime dependencies', () => {
    const pkg = JSON.parse(readFileSync('package.json', 'utf8')) as { dependencies: Record<string, string> };
    expect(Object.keys(pkg.dependencies).sort()).toEqual(['lucide-react', 'react', 'react-dom'].sort());
  });
});
