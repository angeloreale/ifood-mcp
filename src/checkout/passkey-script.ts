/**
 * Browser side of the passkey ceremonies. Shipped inline and allowed by its
 * CSP hash (see ui.ts). Reads its parameters from data-* attributes on #pk:
 *   data-mode="approve"  data-id="<approval id>"
 *   data-mode="unlock"   (confirm with an existing passkey, then register a new one)
 *   data-mode="register" data-ticket="<ticket>"
 */
export const PASSKEY_SCRIPT = `
(function(){
  var box = document.getElementById('pk');
  if (!box) return;
  var btn = document.getElementById('pk-btn');
  var msg = document.getElementById('pk-msg');
  function say(t, kind){ msg.textContent = t; msg.className = 'pk-msg ' + (kind || ''); }
  if (!window.PublicKeyCredential || !navigator.credentials) {
    say('Este navegador não suporta passkeys. Use o Safari do iPhone com o Tailscale ligado.', 'err');
    btn.disabled = true; return;
  }
  function b2a(s){ s = s.replace(/-/g,'+').replace(/_/g,'/'); while (s.length % 4) s += '=';
    var b = atob(s), u = new Uint8Array(b.length); for (var i=0;i<b.length;i++) u[i]=b.charCodeAt(i); return u.buffer; }
  function a2b(buf){ var u = new Uint8Array(buf), s=''; for (var i=0;i<u.length;i++) s += String.fromCharCode(u[i]);
    return btoa(s).replace(/\\+/g,'-').replace(/\\//g,'_').replace(/=+$/,''); }
  function post(url, body){
    return fetch(url, { method:'POST', credentials:'same-origin', headers:{'Content-Type':'application/json'}, body: JSON.stringify(body||{}) })
      .then(function(r){ return r.json().catch(function(){ return {error:'Resposta inválida do servidor ('+r.status+').'}; })
        .then(function(j){ if (!r.ok || j.error) throw new Error(j.error || ('Erro '+r.status)); return j; }); });
  }
  function getOpts(o){
    var pk = Object.assign({}, o, { challenge: b2a(o.challenge) });
    if (o.allowCredentials) pk.allowCredentials = o.allowCredentials.map(function(c){ return Object.assign({}, c, {id: b2a(c.id)}); });
    return pk;
  }
  function createOpts(o){
    var pk = Object.assign({}, o, { challenge: b2a(o.challenge), user: Object.assign({}, o.user, {id: b2a(o.user.id)}) });
    if (o.excludeCredentials) pk.excludeCredentials = o.excludeCredentials.map(function(c){ return Object.assign({}, c, {id: b2a(c.id)}); });
    return pk;
  }
  function assertionJson(c){
    var r = c.response;
    return { id: c.id, rawId: a2b(c.rawId), type: c.type, authenticatorAttachment: c.authenticatorAttachment || undefined,
      clientExtensionResults: c.getClientExtensionResults ? c.getClientExtensionResults() : {},
      response: { clientDataJSON: a2b(r.clientDataJSON), authenticatorData: a2b(r.authenticatorData),
        signature: a2b(r.signature), userHandle: r.userHandle ? a2b(r.userHandle) : undefined } };
  }
  function attestationJson(c){
    var r = c.response;
    return { id: c.id, rawId: a2b(c.rawId), type: c.type, authenticatorAttachment: c.authenticatorAttachment || undefined,
      clientExtensionResults: c.getClientExtensionResults ? c.getClientExtensionResults() : {},
      response: { clientDataJSON: a2b(r.clientDataJSON), attestationObject: a2b(r.attestationObject),
        transports: r.getTransports ? r.getTransports() : undefined } };
  }
  function authenticate(base){
    return post(base + '/options').then(function(o){
      return navigator.credentials.get({ publicKey: getOpts(o) });
    }).then(function(c){
      if (!c) throw new Error('Cancelado.');
      return post(base + '/verify', { response: assertionJson(c) });
    });
  }
  function register(ticket){
    say('Confirme com Face ID para cadastrar…');
    return post('/checkout/passkeys/register/options', { ticket: ticket }).then(function(o){
      return navigator.credentials.create({ publicKey: createOpts(o) });
    }).then(function(c){
      if (!c) throw new Error('Cancelado.');
      return post('/checkout/passkeys/register/verify', { ticket: ticket, response: attestationJson(c) });
    }).then(function(){ window.location.href = '/checkout/passkeys?ok=1'; });
  }
  function fail(e){
    var m = (e && e.name === 'NotAllowedError') ? 'Cancelado ou tempo esgotado. Toque de novo para tentar.' : (e && e.message) || String(e);
    say(m, 'err'); btn.disabled = false;
  }
  btn.addEventListener('click', function(){
    btn.disabled = true; say('Aguardando Face ID…');
    var mode = box.getAttribute('data-mode');
    var p;
    if (mode === 'approve') {
      p = authenticate('/checkout/approve/' + box.getAttribute('data-id') + '/passkey')
        .then(function(){ say('Compra autorizada.', 'ok'); window.location.reload(); });
    } else if (mode === 'unlock') {
      p = authenticate('/checkout/passkeys/unlock').then(function(j){ return register(j.ticket); });
    } else if (mode === 'register') {
      p = register(box.getAttribute('data-ticket'));
    } else { p = Promise.reject(new Error('modo desconhecido')); }
    p.catch(fail);
  });
})();
`;
