/* The dashboard's one script (docs/dashboard-design.md). Every page works without it: a form is
   still sent by the browser, to the same address and with the same fields, and the answer is a
   page as before. This file sends no request and reads none, but for the update check (below).
   It does these things:
   - an update check is confirmed in a dialog, and a running one shows its progress in place;
   - the button of a request that takes time says so while it runs (data-busy-label);
   - a second such request is not sent meanwhile: the server runs one at a time, and its refusal
     would replace the answer of the first;
   - while such a request runs, the rail's theme form is not sent from this page either: leaving
     would lose the answer of the request, such as the result of an apply;
   - a project of the rail that takes the focus is brought wholly into view.
   Block comments only: the tests refuse two slashes in a row anywhere in static/. */
(() => {
  'use strict';

  const live = document.getElementById('live');
  let idleContent = [];
  let running = null; /* the button whose request is on its way */

  /* For a screen reader. Emptied first, so that the same words are read again. */
  const say = (text) => {
    if (!live) return;
    live.textContent = '';
    setTimeout(() => { live.textContent = text; }, 50);
  };

  const buttons = () => document.querySelectorAll('[data-busy-label], form.theme button');

  const start = (button) => {
    running = button;
    idleContent = Array.from(button.childNodes);
    button.textContent = button.dataset.busyLabel;
    /* A name given apart from the text would keep saying the idle one. */
    if (button.hasAttribute('aria-label')) {
      button.dataset.idleName = button.getAttribute('aria-label');
      button.removeAttribute('aria-label');
    }
    button.setAttribute('aria-busy', 'true');
    /* Not disabled: a disabled button drops out of the form being sent and loses the focus. */
    buttons().forEach((other) => other.setAttribute('aria-disabled', 'true'));
    say(button.dataset.busyLabel);
  };

  const stop = () => {
    const button = running;
    running = null;
    if (!button) return;
    button.replaceChildren(...idleContent);
    idleContent = [];
    if (button.dataset.idleName !== undefined) {
      button.setAttribute('aria-label', button.dataset.idleName);
    }
    button.removeAttribute('aria-busy');
    buttons().forEach((other) => other.removeAttribute('aria-disabled'));
  };

  document.addEventListener('submit', (event) => {
    if (event.target.classList.contains('theme')) { /* at once, unless a request runs here */
      if (running) event.preventDefault();
      return;
    }
    const button = event.submitter || event.target.querySelector('[data-busy-label]');
    if (!button || !button.dataset.busyLabel) return; /* a search: at once */
    if (running) event.preventDefault();
    else start(button);
  });

  const toggle = document.querySelector('.rail-toggle');
  if (toggle) {
    toggle.hidden = false;
    toggle.addEventListener('click', () => {
      const folded = document.body.classList.toggle('rail-folded');
      toggle.setAttribute('aria-expanded', String(!folded));
      toggle.title = folded ? '패널 펼치기' : '패널 접기';
      toggle.setAttribute('aria-label', toggle.title);
    });
  }

  const kindHelp = document.querySelector('.kind-help');
  if (kindHelp) {
    const button = kindHelp.querySelector('button');
    const tip = kindHelp.querySelector('[popover]');
    if (typeof tip.showPopover === 'function') {
      kindHelp.addEventListener('pointerenter', (event) => {
        if (event.pointerType === 'mouse') tip.showPopover();
      });
      kindHelp.addEventListener('pointerleave', () => {
        if (!button.matches(':focus-visible')) tip.hidePopover();
      });
      button.addEventListener('focus', () => {
        if (button.matches(':focus-visible')) tip.showPopover();
      });
      button.addEventListener('blur', () => tip.hidePopover());
    }
  }

  /* Between 46rem and 80rem the rail is a row that scrolls sideways. A browser counts a link
     whose edge shows as in view and does not scroll to it, which leaves the focus on a name that
     cannot be seen. The row's scroll-padding keeps the focus ring inside it too. */
  const rail = document.querySelector('.tabs ul');
  if (rail) {
    rail.addEventListener('focusin', (event) => {
      event.target.scrollIntoView({ block: 'nearest', inline: 'nearest' });
    });
  }

  /* The update check (templates/confirm.html, check.html). These are the two places where this
     file reads the dashboard's own pages; it still sends nothing a form of the page would not
     send, and both work without it.

     A form that asks for a check only asks for its confirmation, which runs nothing. Its answer
     is read here and the confirmation shown in a dialog over this page, so that cancelling
     leaves the page as it was. The dialog's own form, the confirmed check, is the browser's to
     send: it opens the check's page. Whatever else the answer is (a refusal, an error page) is
     left to the browser too: the same form is sent again as a page would send it. */
  const asksCheck = (form) => /\/projects\/[0-9]+\/previews$/.test(new URL(form.action).pathname)
    && !form.elements.confirm;
  let asking = false;

  document.addEventListener('submit', (event) => {
    const form = event.target;
    if (event.defaultPrevented || form.dataset.plain || !asksCheck(form)) return;
    if (typeof HTMLDialogElement !== 'function') return;
    event.preventDefault();
    if (asking) return;
    asking = true;
    const opener = event.submitter;
    const plain = () => { form.dataset.plain = '1'; form.requestSubmit(opener); };
    let body;
    try {
      body = new URLSearchParams(new FormData(form, opener)); /* the button's own name and value */
    } catch (error) {
      asking = false;
      plain();
      return;
    }
    fetch(form.action, { method: 'POST', body })
      .then((response) => response.text())
      .then((html) => {
        const answer = new DOMParser().parseFromString(html, 'text/html');
        const sheet = answer.getElementById('confirm-check');
        if (!sheet) { plain(); return; }
        const dialog = document.createElement('dialog');
        dialog.className = 'confirm-modal';
        dialog.setAttribute('aria-labelledby', 'confirm-title');
        dialog.append(document.adoptNode(sheet));
        dialog.addEventListener('click', (click) => {
          if (click.target.closest('[data-cancel]')) { click.preventDefault(); dialog.close(); }
        });
        /* Esc closes it as the cancel link does; the focus goes back to the button. */
        dialog.addEventListener('close', () => { dialog.remove(); if (opener) opener.focus(); });
        document.body.append(dialog);
        dialog.showModal();
        /* On the question, not on a button: Enter pressed twice must not start the check. */
        dialog.querySelector('#confirm-title').focus();
      })
      .catch(plain)
      .finally(() => { asking = false; });
  });

  /* A running check's page: this address is read again and what it says now is put into what the
     page shows, with nothing made up in between. A page without the progress is a check that
     ended, and the browser loads it. The words for a screen reader are said when they change. */

  /* A part that says the same is left as it is, and one that differs only in its attributes
     takes them: nothing that moves starts again, and the bee and the bar go on from where
     they are. A part of another shape is replaced by the new one. */
  const renew = (shown, next) => {
    if (shown.isEqualNode(next)) return;
    if (shown.nodeType !== 1 || next.nodeType !== 1 || shown.tagName !== next.tagName
        || shown.childNodes.length !== next.childNodes.length) {
      shown.replaceWith(document.adoptNode(next));
      return;
    }
    [...shown.attributes].forEach(({ name }) => {
      if (!next.hasAttribute(name)) shown.removeAttribute(name);
    });
    [...next.attributes].forEach(({ name, value }) => {
      if (shown.getAttribute(name) !== value) shown.setAttribute(name, value);
    });
    const parts = [...next.childNodes];
    [...shown.childNodes].forEach((part, at) => renew(part, parts[at]));
  };

  /* The bee's place is an attribute of the page (check.html), which no style can carry from
     one value to the next. So the change is made at once, and where motion is not to be
     reduced the bee is drawn from where it was to where it now belongs. */
  const calm = matchMedia('(prefers-reduced-motion: reduce)');
  const fly = (shown, change) => {
    const bee = shown.querySelector('.bee-fly');
    const from = bee && bee.getBoundingClientRect().left;
    change();
    if (!bee || !bee.isConnected || calm.matches) return;
    const by = from - bee.getBoundingClientRect().left;
    if (by) {
      bee.animate([{ transform: `translateX(${by}px)`, offset: 0 }],
        { duration: 500, easing: 'cubic-bezier(.3, .7, .3, 1)' });
    }
  };

  const watch = () => {
    const shown = document.getElementById('check-progress');
    if (!shown) return;
    const lost = document.getElementById('check-lost');
    const wait = () => setTimeout(watch, 1000 * (Number(shown.dataset.refresh) || 3));
    fetch(location.href)
      .then((response) => response.text())
      .then((html) => {
        const answer = new DOMParser().parseFromString(html, 'text/html');
        const next = answer.getElementById('check-progress');
        if (!next) {
          /* The result of a check whose packages were being counted (templates/preview.html):
             all of them are analyzed, so the bee ends on the goal cell before the result is
             loaded (check.css .landed). Anything else, such as a failure, is loaded at once. */
          const bee = answer.querySelector('section.preview')
            && shown.querySelector('.groove + .air .bee');
          if (!bee) { location.reload(); return; }
          fly(shown, () => bee.setAttribute('x', '100%'));
          shown.classList.add('landed');
          setTimeout(() => location.reload(), 700);
          return;
        }
        const said = next.querySelector('#check-said').textContent;
        if (said !== shown.querySelector('#check-said').textContent) say(said);
        fly(shown, () => renew(shown, next));
        if (lost) lost.hidden = true;
        wait();
      })
      .catch(() => { if (lost) lost.hidden = false; wait(); });
  };
  const progress = document.getElementById('check-progress');
  if (progress) setTimeout(watch, 1000 * (Number(progress.dataset.refresh) || 3));

  /* A finished check's trace (templates/flow.html): the stages it recorded as run, drawn again
     one by one in their run order and said to be a replay. Nothing is read or sent and nothing
     changes; the pacing is the screen's, not the run's. Pending and skipped stages are not
     replayed: they did not run. Not offered where motion is to be reduced, where the diagram as
     it stands is all of it. The same button, or Escape, stops it. */
  const replay = document.querySelector('.flow-replay');
  if (replay && !calm.matches) {
    const button = replay.querySelector('button');
    const steps = replay.closest('.flow').querySelector('.flow-steps');
    const ran = [...steps.children]
      .filter((step) => !['pending', 'skipped'].includes(step.dataset.state));
    let timer = null;
    const end = (said) => {
      clearTimeout(timer);
      timer = null;
      steps.classList.remove('replaying');
      ran.forEach((step) => step.classList.remove('replay-seen', 'replay-now'));
      button.textContent = '검사 기록 재생';
      if (said) say(said);
    };
    const show = (at) => {
      ran.forEach((step) => step.classList.remove('replay-now'));
      if (at >= ran.length) { end('기록된 흐름 다시 보기를 마쳤습니다.'); return; }
      ran[at].classList.add('replay-seen', 'replay-now');
      timer = setTimeout(() => show(at + 1), 700);
    };
    if (ran.length) {
      replay.hidden = false;
      button.addEventListener('click', () => {
        if (timer !== null) { end('기록된 흐름 다시 보기를 멈췄습니다.'); return; }
        steps.classList.add('replaying');
        button.textContent = '재생 중지';
        say('검사 기록을 재생합니다.');
        show(0);
      });
      document.addEventListener('keydown', (event) => {
        if (event.key === 'Escape' && timer !== null) end('기록된 흐름 다시 보기를 멈췄습니다.');
      });
      calm.addEventListener('change', () => {
        if (calm.matches) { end(); replay.hidden = true; }
      });
    }
  }

  /* A page the browser's back button brings back as it was left: nothing runs any more. */
  window.addEventListener('pageshow', (event) => { if (event.persisted) stop(); });
})();

/* Without native dialogs, the link still opens the same confirmation as a page. */
document.addEventListener('click', (event) => {
  const link = event.target.closest('a');
  if (!link || event.defaultPrevented || event.button !== 0 || event.altKey ||
      event.ctrlKey || event.metaKey || event.shiftKey) return;
  const opened = link.closest('.remove-modal');
  if (opened) {
    event.preventDefault();
    opened.close();
    return;
  }
  if (!link.dataset.confirmDialog) return;
  const dialog = document.getElementById(link.dataset.confirmDialog);
  if (!dialog || typeof dialog.showModal !== 'function') return;
  event.preventDefault();
  dialog.addEventListener('close', () => link.focus(), { once: true });
  dialog.showModal();
  dialog.querySelector('.unregister-actions a').focus();
});
