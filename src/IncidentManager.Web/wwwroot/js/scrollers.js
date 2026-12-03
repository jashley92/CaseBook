// A box that scrolls (a wide table on a phone, a long code block) and holds nothing that takes focus can't be scrolled
// from the keyboard (WCAG 2.1.1; axe's scrollable-region-focusable). While a box scrolls with nothing focusable in it,
// it takes focus itself (tabindex="0", with app.css's focus ring); when it stops scrolling, or gains a link or a button,
// that's taken back. Blazor redraws the page at any time, so the boxes are looked at again after each change, once per
// frame. Only boxes this script marked (data-im-scroller) are ever changed back.
(function () {
    'use strict';

    // The boxes that scroll: the tables a phone makes scroll (app.css, max-width 640.98px), the scroll wrappers, and code.
    var BOXES = '.im-main table.table, .im-main .table-responsive, .im-main .im-c-table-wrap, .im-main pre';
    var FOCUSABLE = 'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';
    var queued = false;

    function scrolls(el) {
        var s = getComputedStyle(el);
        return (el.scrollWidth > el.clientWidth + 1 && /auto|scroll/.test(s.overflowX))
            || (el.scrollHeight > el.clientHeight + 1 && /auto|scroll/.test(s.overflowY));
    }

    function sweep() {
        queued = false;
        var boxes = document.querySelectorAll(BOXES);
        for (var i = 0; i < boxes.length; i++) {
            var el = boxes[i];
            var mine = el.hasAttribute('data-im-scroller');
            var needs = scrolls(el) && !el.querySelector(FOCUSABLE);
            if (needs && !mine && !el.hasAttribute('tabindex')) {
                el.setAttribute('tabindex', '0');
                el.setAttribute('data-im-scroller', '');
            } else if (!needs && mine) {
                el.removeAttribute('tabindex');
                el.removeAttribute('data-im-scroller');
            }
        }
    }

    function queue() {
        if (queued) return;
        queued = true;
        requestAnimationFrame(sweep);
    }

    function start() {
        new MutationObserver(queue).observe(document.body, { childList: true, subtree: true });
        window.addEventListener('resize', queue);
        queue();
    }

    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start);
    else start();
})();
