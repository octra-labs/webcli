// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2023-2026 Octra Labs <dev@octra.org>
// NikBel0x ヽ(*・ω・)ﾉ
// Julia L.
// Review: Vadim S.

(() => {
  'use strict'
  const send = window.fetch.bind(window)
  try { localStorage.removeItem('octra-browser-access') } catch (_) {}
  if ((location.hash || '').startsWith('#webcli='))
    history.replaceState(history.state, '', location.pathname + (location.search || ''))

  window.fetch = async (input, options) => {
    const request = new Request(input, options)
    const url = new URL(request.url)
    if (url.origin !== location.origin || !url.pathname.startsWith('/api/')) return send(request)
    const explicit = request.headers.has('Authorization')
    const outgoing = new Request(request, {
      credentials: explicit ? 'omit' : 'same-origin',
      cache: 'no-store'
    })
    const response = await send(outgoing)
    const statusPath = url.pathname === '/api/wallet/status' || url.pathname === '/api/browser/status'
    if (response.status === 401
      && response.headers.get('WWW-Authenticate') === 'Bearer realm="webcli-launch"'
      && !explicit && !statusPath) {
      location.replace('/')
    }
    return response
  }
})()
