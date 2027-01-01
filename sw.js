// 설치형 앱에 필요한 최소한의 코드. 회원 자료는 기기에 저장하지 않는다.
// 인터넷이 끊겼을 때만 안내 화면을 대신 보여 준다.
const OFF=`<!doctype html><html lang="ko"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>연결 안 됨</title><body style="margin:0;min-height:100vh;display:grid;place-content:center;justify-items:center;gap:14px;text-align:center;background:#fbf0a0;color:#1c1a14;font:18px/1.6 sans-serif;padding:24px;box-sizing:border-box"><b style="font-size:24px">인터넷에 연결되지 않았습니다</b><span>연결을 확인하고 다시 열어 주세요.</span><a href="" style="background:#1c1a14;color:#fff;padding:12px 24px;border-radius:8px;text-decoration:none;font-weight:600">다시 열기</a>`;
self.addEventListener('install',()=>self.skipWaiting());
self.addEventListener('activate',e=>e.waitUntil(caches.keys().then(k=>Promise.all(k.map(x=>caches.delete(x)))).then(()=>self.clients.claim())));
self.addEventListener('fetch',e=>{if(e.request.mode==='navigate')e.respondWith(fetch(e.request).catch(()=>new Response(OFF,{headers:{'Content-Type':'text/html; charset=utf-8','Cache-Control':'no-store'}})))});
