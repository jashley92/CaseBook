// CAP-42: writing an email template's tokens (AdminEmailTemplates). CSP-safe: an external file wired by event delegation,
// so the page needs no interop call. In an editor marked [data-te] (its tokens in data-te-names, as JSON
// [{ n: name, d: what it becomes }]), its boxes ([data-te-target]) take tokens two ways:
//   - A token button ([data-te-insert]) puts its text where the cursor was in the box last used (the body,
//     [data-te-default], when neither has been), replacing what was selected there, and leaves the cursor after it.
//   - Typing "{{" opens a list of the names that match what follows ([data-te-list-for]), just under the "{{". Up and
//     Down move through it, Enter or Tab writes the name and closes the braces, Escape closes the list. A screen reader
//     hears how many match ([data-te-status]).
// And the check's "Show where" ([data-te-select]) selects the trouble in its box.
// Edits go through execCommand('insertText') where the browser has it, so Ctrl+Z undoes them, and fire an input event so
// Blazor's binding hears them. The text work is small pure functions on { text, start, end }.
(function () {
    'use strict';

    // --- the text ---------------------------------------------------------------------------------------------------

    // What's typed after the last "{{" before the cursor on its line, when it could still become a token's name.
    var OPEN = /\{\{\s*([A-Za-z0-9_]{0,40})$/;

    function suggest(state) {
        if (state.start !== state.end) return null;
        var before = state.text.slice(Math.max(0, state.start - 48), state.start);
        var lineStart = before.lastIndexOf('\n');
        if (lineStart >= 0) before = before.slice(lineStart + 1);
        var m = OPEN.exec(before);
        if (!m) return null;
        return { from: state.start - m[0].length, query: m[1] };
    }

    // The names that start with what's typed, then those that have it inside ("number" finds CaseNumber), at most 8.
    function matches(names, query) {
        var q = (query || '').toLowerCase(), first = [], then = [];
        names.forEach(function (p) {
            var n = p.n.toLowerCase();
            if (n.indexOf(q) === 0) first.push(p);
            else if (q && n.indexOf(q) > 0) then.push(p);
        });
        return first.concat(then).slice(0, 8);
    }

    // The name written in, braces closed (or the "}}" already there kept), the cursor after them.
    function complete(state, found, name) {
        var t = state.text, end = state.end;
        var closing = t.slice(end, end + 2) === '}}' ? 2 : 0;
        var piece = '{{' + name + '}}';
        return { from: found.from, to: end + closing, insert: piece, caret: found.from + piece.length };
    }

    // Text put in place of the selection (at the cursor when nothing is selected), the cursor after it.
    function insertAt(state, piece) {
        return { from: state.start, to: state.end, insert: piece, caret: state.start + piece.length };
    }

    // --- the page ---------------------------------------------------------------------------------------------------

    function scope(el) { return el && el.closest ? el.closest('[data-te]') : null; }
    function isTarget(el) { return !!(el && el.matches && el.matches('[data-te-target]')); }

    function namesOf(editor) {
        try { return JSON.parse(editor.getAttribute('data-te-names') || '[]'); }
        catch (_) { return []; }
    }

    // The box a token button writes into: the one last used in its editor, else the body.
    function targetFor(editor) {
        var last = editor.__teLast;
        if (last && last.isConnected) return last;
        return editor.querySelector('[data-te-target][data-te-default]') || editor.querySelector('[data-te-target]');
    }

    function remember(el) {
        el.__teSel = { start: el.selectionStart, end: el.selectionEnd };
        var editor = scope(el);
        if (editor) editor.__teLast = el;
    }

    function stateOf(el, saved) {
        var sel = saved || { start: el.selectionStart, end: el.selectionEnd };
        var max = el.value.length;
        return { text: el.value, start: Math.min(sel.start, max), end: Math.min(sel.end, max) };
    }

    // Applies an edit, undoably where the browser lets it, and tells Blazor.
    function apply(el, edit) {
        el.focus();
        el.setSelectionRange(edit.from, edit.to);
        var done = false;
        try { done = document.execCommand && document.execCommand('insertText', false, edit.insert); } catch (_) { done = false; }
        if (!done || el.value.slice(edit.from, edit.from + edit.insert.length) !== edit.insert) {
            el.setRangeText(edit.insert, edit.from, edit.to, 'end');
            el.dispatchEvent(new Event('input', { bubbles: true }));
        }
        el.setSelectionRange(edit.caret, edit.caret);
        remember(el);
    }

    // A token button. Capture, so the box's selection is read before anything else runs.
    document.addEventListener('click', function (e) {
        var btn = e.target.closest && e.target.closest('[data-te-insert]');
        if (!btn || btn.disabled) return;
        var editor = scope(btn);
        var el = editor && targetFor(editor);
        if (!el) return;
        apply(el, insertAt(stateOf(el, el.__teSel), btn.getAttribute('data-te-insert')));
    }, true);

    // The check's "Show where": the trouble selected in its box. The page checked the text as it was a moment ago, so if
    // it has moved since, the nearest place it's written is taken.
    document.addEventListener('click', function (e) {
        var btn = e.target.closest && e.target.closest('[data-te-select]');
        if (!btn) return;
        var el = document.getElementById(btn.getAttribute('data-te-select'));
        if (!el) return;
        var text = btn.getAttribute('data-te-text') || '';
        var from = parseInt(btn.getAttribute('data-te-from'), 10) || 0;
        if (text && el.value.substr(from, text.length) !== text) {
            var before = el.value.lastIndexOf(text, from), after = el.value.indexOf(text, from);
            from = before < 0 ? after : after < 0 ? before : (from - before <= after - from ? before : after);
            if (from < 0) from = 0;
        }
        var to = Math.min(el.value.length, from + text.length);
        el.focus();
        el.setSelectionRange(from, to);
        if (el.tagName === 'TEXTAREA') {
            // A textarea doesn't scroll to a selection set from script in every browser: put its line near the top.
            var line = el.value.slice(0, from).split('\n').length - 1;
            var lineHeight = parseFloat(getComputedStyle(el).lineHeight) || 20;
            el.scrollTop = Math.max(0, (line - 2) * lineHeight);
        }
        el.scrollIntoView({ block: 'nearest' });
        remember(el);
    });

    ['focusin', 'keyup', 'mouseup', 'select'].forEach(function (type) {
        document.addEventListener(type, function (e) { if (isTarget(e.target)) remember(e.target); }, true);
    });

    // --- where the caret is drawn ------------------------------------------------------------------------------------

    // A box can't say where its text is drawn, so a copy of it is laid out off screen with the same font, size and
    // wrapping, and the caret's place measured there, in the box's field ([data-te-field], the list's positioned parent).
    var COPIED = ['boxSizing', 'width', 'paddingTop', 'paddingRight', 'paddingBottom', 'paddingLeft', 'borderTopWidth',
        'borderRightWidth', 'borderBottomWidth', 'borderLeftWidth', 'borderStyle', 'fontFamily', 'fontSize', 'fontWeight',
        'fontStyle', 'fontVariant', 'fontStretch', 'lineHeight', 'letterSpacing', 'wordSpacing', 'textIndent',
        'textTransform', 'tabSize', 'textAlign'];

    function fieldOf(el) { return el.closest('[data-te-field]') || el.parentElement; }

    function caretAt(el, at) {
        var field = fieldOf(el), fr = field.getBoundingClientRect(), er = el.getBoundingClientRect();
        var ox = er.left - fr.left - field.clientLeft, oy = er.top - fr.top - field.clientTop;
        var cs = getComputedStyle(el), copy = document.createElement('div');
        COPIED.forEach(function (p) { copy.style[p] = cs[p]; });
        Object.assign(copy.style, { position: 'absolute', visibility: 'hidden', top: '0', left: '-9999px', height: 'auto',
            overflow: 'hidden', whiteSpace: el.tagName === 'TEXTAREA' ? 'pre-wrap' : 'pre', overflowWrap: 'break-word' });
        var mark = document.createElement('span');
        mark.textContent = '​';
        copy.appendChild(document.createTextNode(el.value.slice(0, at)));
        copy.appendChild(mark);
        document.body.appendChild(copy);
        var base = copy.getBoundingClientRect(), r = mark.getBoundingClientRect();
        copy.remove();
        var left = Math.max(el.clientLeft, Math.min(r.left - base.left - el.scrollLeft, el.clientLeft + el.clientWidth));
        var top = Math.max(el.clientTop, Math.min(r.top - base.top - el.scrollTop, el.clientTop + el.clientHeight - r.height));
        return { left: ox + left, top: oy + top, height: r.height };
    }

    // --- the list at the caret ---------------------------------------------------------------------------------------

    function listFor(el) { return el.id ? document.querySelector('[data-te-list-for="' + el.id + '"]') : null; }
    function statusFor(el) { var editor = scope(el); return editor ? editor.querySelector('[data-te-status]') : null; }

    // aria-expanded only on a combobox (the subject's input): a textarea can't take that role, so the body says it
    // has a list open through aria-controls and aria-activedescendant alone (axe aria-allowed-attr).
    function expanded(el, on) { if (el.getAttribute('role') === 'combobox') el.setAttribute('aria-expanded', on ? 'true' : 'false'); }

    function close(el) {
        if (!el.__teFound) return;
        var list = listFor(el);
        if (list) { list.hidden = true; list.textContent = ''; }
        el.__teFound = null;
        expanded(el, false);
        el.removeAttribute('aria-activedescendant');
        var status = statusFor(el);
        if (status) status.textContent = '';
    }

    function highlight(el, i) {
        var list = listFor(el);
        if (!list) return;
        var opts = list.querySelectorAll('[role="option"]');
        if (!opts.length) return;
        i = (i + opts.length) % opts.length;
        opts.forEach(function (o, k) {
            o.setAttribute('aria-selected', k === i ? 'true' : 'false');
            o.classList.toggle('active', k === i);
        });
        el.__teActive = i;
        el.setAttribute('aria-activedescendant', opts[i].id);
        opts[i].scrollIntoView({ block: 'nearest' });
    }

    function open(el) {
        var editor = scope(el), list = listFor(el);
        if (!editor || !list) return;
        var found = suggest(stateOf(el));
        var shown = found ? matches(namesOf(editor), found.query) : [];
        if (!found || !shown.length) { close(el); return; }
        el.__teFound = found;
        list.textContent = '';
        shown.forEach(function (p, i) {
            var li = document.createElement('li');
            li.id = el.id + '-opt-' + i;
            li.className = 'dropdown-item text-wrap';
            li.setAttribute('role', 'option');
            li.setAttribute('aria-selected', 'false');
            li.setAttribute('data-te-name', p.n);
            var name = document.createElement('span');
            name.className = 'font-monospace';
            name.textContent = '{{' + p.n + '}}';
            var what = document.createElement('span');
            what.className = 'd-block small';
            what.textContent = p.d;
            li.appendChild(name);
            li.appendChild(what);
            list.appendChild(li);
        });
        list.hidden = false;
        var caret = caretAt(el, found.from);
        var field = fieldOf(el);
        list.style.left = Math.max(0, Math.min(caret.left, field.clientWidth - list.offsetWidth)) + 'px';
        list.style.top = (caret.top + caret.height + 4) + 'px';
        expanded(el, true);
        highlight(el, 0);
        var status = statusFor(el);
        if (status) status.textContent = shown.length === 1 ? '1 token matches. Enter to insert it.'
            : shown.length + ' tokens match. Up and Down to choose, Enter to insert.';
    }

    function accept(el, name) {
        var found = el.__teFound;
        if (!found) return;
        close(el);
        apply(el, complete(stateOf(el), found, name));
    }

    document.addEventListener('input', function (e) { if (isTarget(e.target)) open(e.target); });

    // On the window and in capture, so these keys are the list's before the page's shortcuts (keymap.js) see them.
    window.addEventListener('keydown', function (e) {
        var el = e.target;
        if (!isTarget(el) || !el.__teFound) return;
        var list = listFor(el);
        if (!list || list.hidden) return;
        var opts = list.querySelectorAll('[role="option"]');
        var key = e.key;
        if (key === 'ArrowDown' || key === 'ArrowUp') highlight(el, (el.__teActive || 0) + (key === 'ArrowDown' ? 1 : -1));
        else if ((key === 'Enter' || key === 'Tab') && !e.ctrlKey && !e.metaKey && !e.shiftKey && !e.altKey)
            accept(el, opts[el.__teActive || 0].getAttribute('data-te-name'));
        else if (key === 'Escape') close(el);
        else return;
        // Handled here: not a new line, a move of focus or the page's Escape.
        e.preventDefault();
        e.stopImmediatePropagation();
    }, true);

    // A click on an option writes it; the press doesn't take focus from the box.
    document.addEventListener('mousedown', function (e) {
        if (e.target.closest && e.target.closest('[data-te-list-for] [role="option"]')) e.preventDefault();
    }, true);
    document.addEventListener('click', function (e) {
        var opt = e.target.closest && e.target.closest('[data-te-list-for] [role="option"]');
        if (!opt) return;
        var el = document.getElementById(opt.closest('[data-te-list-for]').getAttribute('data-te-list-for'));
        if (el) accept(el, opt.getAttribute('data-te-name'));
    });

    document.addEventListener('focusout', function (e) { if (isTarget(e.target)) close(e.target); });
})();
