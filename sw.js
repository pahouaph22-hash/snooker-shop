// ເປີດເວັບໄດ້ຕອນເນັດຕັດ: ໃຊ້ຂອງໃໝ່ຈາກເນັດກ່ອນ, ຖ້າບໍ່ໄດ້ຈຶ່ງໃຊ້ທີ່ເກັບໄວ້
const C = 'snooker-shop-1';
self.addEventListener('install', e => e.waitUntil(caches.open(C).then(c => c.addAll(['./', 'vendor/supabase.js'])).then(() => self.skipWaiting())));
self.addEventListener('activate', e => e.waitUntil(caches.keys().then(k => Promise.all(k.filter(x => x !== C).map(x => caches.delete(x)))).then(() => self.clients.claim())));
self.addEventListener('fetch', e => {
  const u = new URL(e.request.url), own = u.origin === location.origin;
  if (e.request.method !== 'GET' || !(own || /^fonts\.(googleapis|gstatic)\.com$/.test(u.host))) return;
  const key = e.request.mode === 'navigate' ? './' : e.request;
  e.respondWith((async () => {
    const c = await caches.open(C), old = await c.match(key);
    if (old && !own) return old;
    const net = fetch(own ? new Request(u.href, { cache: 'no-cache' }) : e.request).then(r => { if (r.ok || r.type === 'opaque') c.put(key, r.clone()); return r; });
    net.catch(() => {});
    if (!old) return net;
    return Promise.race([net.catch(() => old), new Promise(r => setTimeout(() => r(old), 5000))]);
  })());
});
