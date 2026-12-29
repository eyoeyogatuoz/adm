
import worker from '../../worker.js';

export async function onRequest(context) {
  const url = new URL(context.request.url);

  // Halaman website tetap dilayani oleh Cloudflare Pages
  if (!url.pathname.startsWith('/api/')) {
    return context.next();
  }

  // Hanya request API yang diteruskan ke worker
  return worker.fetch(context.request, context.env);
}
