'use strict';
(() => {
  function post(route, payload) {
    return fetch('/native/' + route, {
      method:'POST', credentials:'omit', headers:{'Content-Type':'application/json'},
      body:JSON.stringify(payload)
    }).then(response => {
      if (!response.ok) throw new Error('Appa could not complete that action.');
    });
  }
  // Keep rapid commands in order, including tab selection and find-as-you-type.
  let pending = Promise.resolve();
  const bridge = {
    send(payload) {
      pending = pending.then(() => post('navigation', payload)).catch(() => {
        document.getElementById('address').setCustomValidity('Appa could not complete that action. Try again.');
        document.getElementById('address').reportValidity();
      });
    },
    bookmarks:request => post('bookmarks', request),
    painted:transitionId => post('painted', {transitionId})
  };
  Object.defineProperty(window,'appaNavigation',{value:Object.freeze(bridge)});
})();
