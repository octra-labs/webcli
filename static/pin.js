// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2023-2026 Octra Labs <dev@octra.org>
// NikBel0x ヽ(*・ω・)ﾉ
// Julia L.
// Review: Vadim S.

const requestPin = (title, message) => new Promise((resolve, reject) => {
  if (document.getElementById('pin-prompt')) {
    reject(new Error('PIN entry already open'));
    return;
  }
  const previous = document.activeElement;
  const overlay = document.createElement('div');
  const box = document.createElement('form');
  const heading = document.createElement('h2');
  const detail = document.createElement('p');
  const group = document.createElement('div');
  const label = document.createElement('label');
  const user = document.createElement('input');
  const row = document.createElement('div');
  const input = document.createElement('input');
  const toggle = document.createElement('button');
  const buttons = document.createElement('div');
  const cancel = document.createElement('button');
  const confirm = document.createElement('button');
  overlay.id = 'pin-prompt';
  overlay.className = 'modal-bg show';
  box.className = 'modal-box';
  box.setAttribute('role', 'dialog');
  box.setAttribute('aria-modal', 'true');
  box.setAttribute('aria-labelledby', 'pin-title');
  box.setAttribute('aria-describedby', 'pin-message');
  heading.id = 'pin-title';
  heading.textContent = title;
  detail.id = 'pin-message';
  detail.className = 'confirm-detail';
  detail.style.overflowWrap = 'anywhere';
  detail.style.whiteSpace = 'pre-wrap';
  detail.style.textTransform = 'none';
  detail.textContent = message;
  user.type = 'text';
  user.autocomplete = 'username';
  user.value = 'octra-wallet';
  user.readOnly = true;
  user.tabIndex = -1;
  user.setAttribute('aria-hidden', 'true');
  user.style.cssText = 'position:absolute;left:-9999px;width:1px;height:1px;opacity:0';
  group.className = 'input-group';
  label.htmlFor = 'sign-pin';
  label.textContent = 'password (PIN)';
  row.className = 'input-row';
  row.style.display = 'flex';
  row.style.alignItems = 'stretch';
  input.id = 'sign-pin';
  input.type = 'password';
  input.autocomplete = 'current-password';
  input.placeholder = 'wallet password';
  input.required = true;
  input.style.minWidth = '0';
  input.style.flex = '1';
  input.style.letterSpacing = '0.4px';
  toggle.type = 'button';
  toggle.textContent = 'show';
  toggle.setAttribute('aria-pressed', 'false');
  toggle.style.cssText = 'flex:0 0 auto;padding:0 10px;border:1px solid #C0C6D0;border-left:none;background:#E5E9EF;color:#3B567F;font-size:11px;font-weight:600;cursor:pointer';
  toggle.addEventListener('click', () => {
    const reveal = input.type === 'password';
    input.type = reveal ? 'text' : 'password';
    toggle.textContent = reveal ? 'hide' : 'show';
    toggle.setAttribute('aria-pressed', reveal ? 'true' : 'false');
    input.focus();
  });
  buttons.className = 'modal-btns';
  cancel.className = 'btn-cancel';
  cancel.type = 'button';
  cancel.textContent = 'cancel';
  confirm.className = 'btn-confirm';
  confirm.type = 'submit';
  confirm.textContent = 'sign';
  let closed = false;
  const close = value => {
    if (closed) return;
    closed = true;
    input.type = 'password';
    input.value = '';
    document.removeEventListener('keydown', keydown, true);
    window.removeEventListener('pagehide', leave);
    overlay.remove();
    if (previous && previous.isConnected) previous.focus();
    resolve(value);
  };
  const leave = () => close(null);
  const keydown = event => {
    if (event.key === 'Escape') {
      event.preventDefault();
      event.stopPropagation();
      close(null);
    } else if (event.key === 'Tab') {
      const fields = [input, toggle, cancel, confirm];
      const current = fields.indexOf(document.activeElement);
      const next = current < 0 ? 0 : (current + (event.shiftKey ? fields.length - 1 : 1)) % fields.length;
      event.preventDefault();
      fields[next].focus();
    }
  };
  box.addEventListener('submit', event => {
    event.preventDefault();
    if (input.value.length) close(input.value);
    else input.focus();
  });
  cancel.addEventListener('click', leave);
  overlay.addEventListener('click', event => {
    if (event.target === overlay) close(null);
  });
  document.addEventListener('keydown', keydown, true);
  window.addEventListener('pagehide', leave);
  row.append(input, toggle);
  group.append(label, row);
  buttons.append(cancel, confirm);
  box.append(user, heading, detail, group, buttons);
  overlay.append(box);
  document.body.append(overlay);
  input.focus();
});

let pinWallet = null;

const pinLoaded = info => {
  pinWallet = Object.freeze({address: String(info.address || ''), generation: String(info.generation || ''),
    network: String(info.rpc_url || '')});
};

const pinWatch = busy => window.addEventListener('storage', event => {
  if (event.key !== 'octra-network-change') return;
  const reload = () => busy() ? setTimeout(reload, 1000) : window.location.reload();
  reload();
});

const pinCall = async (send, body, message) => {
  const approved = JSON.parse(JSON.stringify(body));
  const loaded = pinWallet;
  const session = Object.freeze({...await send('GET', '/wallet/session')});
  if (!session.address || !/^[0-9]+$/.test(String(session.generation)))
    throw new Error('wallet session unavailable');
  const wallet = await send('GET', '/wallet');
  if (!loaded || [session.address, wallet.address].some(address => address !== loaded.address)
      || [session.generation, wallet.generation].some(generation => String(generation) !== loaded.generation)
      || wallet.rpc_url !== loaded.network)
    throw new Error('wallet or network changed since this page loaded; reload the page');
  const pin = await requestPin('authorize transaction', message + '\nwallet: ' + session.address);
  if (!pin) throw new Error('transaction cancelled before signing');
  return send('POST', '/contract/call', { ...approved, pin }, session);
};