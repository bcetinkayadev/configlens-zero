// Retire the previous app's cache only within this registration.
self.addEventListener('install',event=>event.waitUntil(self.skipWaiting()));
self.addEventListener('activate',event=>event.waitUntil((async()=>{
 await caches.delete('configlens-zero-shell-v2');
 await self.registration.unregister();
})()));
