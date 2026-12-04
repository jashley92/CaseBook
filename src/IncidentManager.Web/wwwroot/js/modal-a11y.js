// Modal focus management (UX-01). Blazor renders the .modal.d-block dialogs conditionally; when one
// is open the workspace calls imModal.arm(), and imModal.release() once it closes. arm() finds the
// visible trap modal, moves focus into it, and keeps Tab cycling within it; release() restores focus
// to whatever was focused before the modal opened (each dialog's own opener, when one opens over another). Loaded as an external file so it satisfies the
// strict CSP that blocks inline handlers. Escape-to-close is handled by Blazor (@onkeydown).
window.imModal = (function () {
    'use strict';

    var FOCUSABLE = [
        'a[href]', 'button:not([disabled])', 'input:not([disabled])',
        'select:not([disabled])', 'textarea:not([disabled])', '[tabindex]:not([tabindex="-1"])'
    ].join(',');

    var trapped = null;        // the modal element currently trapping focus (the top of the stack)
    // The open dialogs, oldest first, each with what had focus when it opened (its opener) and its declared return
    // target (data-return-focus). A dialog opened over another (a confirmation over a side panel) is pushed, and closing
    // it gives focus back to its own opener and the trap back to the one under it. One remembered opener used to be
    // overwritten by the second dialog, so closing the first could drop focus on the page.
    var stack = [];
    // Popovers that don't trap (the palette, the bell's and the profile's panels): what had focus when each opened.
    var openers = {};

    function focusables(el) {
        return Array.prototype.filter.call(el.querySelectorAll(FOCUSABLE), function (n) {
            // visible only: offsetParent is null for display:none / detached nodes. A folded-away matrix column is
            // inert, so its cells can't take focus: they're not in the cycle either.
            return (n.offsetParent !== null || n === document.activeElement) && !n.closest('[inert]');
        });
    }

    function onKeydown(e) {
        if (!trapped || e.key !== 'Tab') return;
        var f = focusables(trapped);
        if (f.length === 0) { e.preventDefault(); try { trapped.focus(); } catch (_) {} return; }
        var first = f[0], last = f[f.length - 1];
        // A click on the dialog's own text leaves focus on the dialog itself (tabindex="-1"), which is outside the
        // list: Tab goes to the first control and Shift+Tab to the last, rather than out to the page behind.
        if (f.indexOf(document.activeElement) < 0) { e.preventDefault(); (e.shiftKey ? last : first).focus(); return; }
        if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
        else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
    }

    function detach() {
        if (trapped) { document.removeEventListener('keydown', onKeydown, true); trapped = null; }
    }

    function trap(el) {
        detach();
        trapped = el;
        document.addEventListener('keydown', onKeydown, true);
    }

    // A dialog has gone when it left the page, or was hidden (display:none: no boxes).
    function gone(entry) { return !document.contains(entry.el) || entry.el.getClientRects().length === 0; }

    function stacked(el) {
        for (var i = 0; i < stack.length; i++) if (stack[i].el === el) return true;
        return false;
    }

    function alive(el) { return el && el !== document.body && document.contains(el); }

    // Back to what opened it while that is still on screen (the header's Hand off button); the declared target is for
    // an opener that went with the dialog's opening (an item in the Actions menu, which closed).
    function giveBack(entry) {
        var opener = alive(entry.opener) && entry.opener.getClientRects().length > 0 ? entry.opener : null;
        var target = opener || (entry.returnSel && document.querySelector(entry.returnSel));
        if (target) { try { target.focus(); } catch (_) {} return true; }
        return false;
    }

    return {
        // RD-15: bring a non-modal sheet into view and focus its first field (no trap).
        focusIn: function (sel) {
            var el = document.querySelector(sel);
            if (!el) return;
            // The sheet sits just under the case header, at the top of the page.
            try { window.scrollTo({ top: 0, behavior: 'smooth' }); } catch (_) { window.scrollTo(0, 0); }
            var body = el.querySelector('.modal-body');
            var target = (body && focusables(body)[0]) || focusables(el)[0];
            if (target) { try { target.focus({ preventScroll: true }); } catch (_) {} }
        },
        // Move focus into the visible trap modal and start cycling Tab within it. A dialog that isn't a .modal (the
        // ATT&CK matrix panel) names itself with sel.
        arm: function (sel) {
            // BUG-88: the topmost trap: a dialog, else a side panel (the entity or evidence panel, which a dialog can
            // open on top of).
            var el = sel ? document.querySelector(sel)
                : document.querySelector('.modal.d-block.im-trap') || document.querySelector('aside.im-trap');
            if (!el || el === trapped) return;
            // Dialogs that closed without a release (one replaced by another in the same render) come off first; the new
            // one inherits the opener of the last of them when focus went with it.
            var opener = document.activeElement, dropped = null;
            while (stack.length && gone(stack[stack.length - 1])) dropped = stack.pop();
            if (dropped && !alive(opener)) opener = dropped.opener;
            if (stacked(el)) { trap(stack[stack.length - 1].el); return; }   // already open, under another

            // A modal launched from a transient control (e.g. a dropdown item that unmounts when the
            // menu closes) can declare a stable element to return focus to when it closes.
            stack.push({ el: el, opener: opener, returnSel: el.getAttribute('data-return-focus') || (dropped && dropped.returnSel) || null });
            trap(el);
            // Prefer the first focusable inside the body (an input), else any focusable, else the box.
            var body = el.querySelector('.modal-body');
            var target = (body && focusables(body)[0]) || focusables(el)[0] || el;
            try { target.focus(); } catch (_) {}
        },
        // The ATT&CK matrix's columns moved (its filter changed): the grid goes back to its left edge (smoothly where the
        // CSS allows), and focus left in a column that just folded away (made inert), or dropped to the page, goes back
        // to the filter box.
        toStart: function (grid, box) {
            if (!grid) return;
            if (grid.scrollLeft > 0) { try { grid.scrollTo({ left: 0 }); } catch (_) { grid.scrollLeft = 0; } }
            var active = document.activeElement;
            if (box && box.focus && (!active || active === document.body || (active.closest && active.closest('[inert]')))) {
                try { box.focus(); } catch (_) {}
            }
        },
        // A dialog closed: it comes off the stack and focus goes back to what opened it (its declared return target
        // first), and the dialog under it, if any, traps again. Called after the dialog left the page; a release while
        // every dialog is still showing closes the top one, as before.
        release: function () {
            if (!stack.length) { detach(); return; }
            var closed = [];
            for (var i = stack.length - 1; i >= 0; i--) if (gone(stack[i])) closed.push(stack.splice(i, 1)[0]);
            if (!closed.length) closed.push(stack.pop());
            var under = stack[stack.length - 1];
            if (under) trap(under.el); else detach();
            // The oldest of those that closed opened the rest, so its opener is where focus goes back to; failing that,
            // into the dialog still open under them.
            var first = closed[closed.length - 1];
            if (!giveBack(first) && under) {
                var f = focusables(under.el)[0] || under.el;
                try { f.focus(); } catch (_) {}
            }
        },
        // A popover that doesn't trap focus opened (key names it: "palette", "bell", "profile"): remember what had focus.
        opened: function (key) { openers[key] = document.activeElement; },
        // It closed: focus goes back to what opened it, if it went with the popover (it's on the page itself now). A
        // choice that moved focus somewhere on purpose (a dialog, a field, a new page) keeps it there.
        closed: function (key) {
            var back = openers[key];
            delete openers[key];
            var active = document.activeElement;
            if (alive(back) && (!active || active === document.body)) { try { back.focus(); } catch (_) {} }
        }
    };
})();
