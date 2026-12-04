// CAP-44: "Show me around" (ShowMeAround.razor). Places a guide step's card beside the control it's about and rings the
// control, and keeps both on it as the page scrolls (the window or anything inside it), the window resizes, the control
// changes size, or the page redraws it (found again by its selector). Below the control, else above it, else beside it;
// in the lower middle of the window when none fits (a control taller than the window). Never under the sticky top bar.
// Escape closes the guide from anywhere (the page's own Escape handlers don't also see it), and closing gives focus back
// to the button that opened it. Under reduced motion the control is brought into view without smooth scrolling (the
// ring's pulse is CSS's, off there too). CSP-safe (an external file); one guide at a time.
window.imGuide = (function () {
    var card = null, ring = null, selector = null, target = null, owner = null, frame = 0;
    var GAP = 12, EDGE = 8, RING = 4;

    function shown(el) {
        return !!el && el.isConnected && el.getClientRects().length > 0 && !el.closest('[hidden], [inert]');
    }

    // The first element the selector matches that's shown.
    function find(sel) {
        var all;
        try { all = document.querySelectorAll(sel); } catch (e) { return null; }
        for (var i = 0; i < all.length; i++) if (shown(all[i])) return all[i];
        return null;
    }

    function reduced() { return !!window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches; }

    // Where the window is clear of the sticky top bar.
    function high() {
        var bar = document.querySelector('.top-row');
        return (shown(bar) ? Math.max(0, bar.getBoundingClientRect().bottom) : 0) + EDGE;
    }

    function clamp(n, lo, hi) { return Math.max(lo, Math.min(n, hi)); }

    function place() {
        frame = 0;
        if (!card || !card.isConnected) return;
        if (!shown(target)) {
            var now = find(selector);
            if (now !== target) watch(now);
        }
        var w = document.documentElement.clientWidth, h = window.innerHeight, top = high();
        var c = card.getBoundingClientRect(), cw = c.width, ch = c.height;
        var r = shown(target) ? target.getBoundingClientRect() : null;
        var at = null;
        if (r && r.bottom > top && r.top < h) {
            var across = clamp(r.left + r.width / 2 - cw / 2, EDGE, w - cw - EDGE);
            if (r.bottom + GAP + ch <= h - EDGE) at = { side: 'below', top: r.bottom + GAP, left: across };
            else if (r.top - GAP - ch >= top) at = { side: 'above', top: r.top - GAP - ch, left: across };
            else {
                var level = clamp(r.top, top, h - ch - EDGE);
                if (r.right + GAP + cw <= w - EDGE) at = { side: 'right', top: level, left: r.right + GAP };
                else if (r.left - GAP - cw >= EDGE) at = { side: 'left', top: level, left: r.left - GAP - cw };
            }
        }
        at = at || { side: 'none', top: Math.max(top, h - ch - 3 * EDGE), left: Math.max(EDGE, (w - cw) / 2) };
        set(card, 'top', Math.round(at.top) + 'px');
        set(card, 'left', Math.round(at.left) + 'px');
        if (card.dataset.side !== at.side) card.dataset.side = at.side;
        card.classList.add('is-placed');
        if (r) {
            set(ring, 'top', Math.round(r.top - RING) + 'px');
            set(ring, 'left', Math.round(r.left - RING) + 'px');
            set(ring, 'width', Math.round(r.width + 2 * RING) + 'px');
            set(ring, 'height', Math.round(r.height + 2 * RING) + 'px');
            ring.classList.add('is-placed');
        } else if (ring) {
            ring.classList.remove('is-placed');
        }
    }

    // Written only when it changes, so placing never sets off the page watcher.
    function set(el, prop, value) { if (el && el.style[prop] !== value) el.style[prop] = value; }

    // At most once a frame, however many scrolls, resizes and redraws come in it.
    function soon() { if (!frame) frame = requestAnimationFrame(place); }

    var sizeWatch = typeof ResizeObserver === 'function' ? new ResizeObserver(soon) : null;

    // The page redrawing (the control replaced, something added above it): placed again. Not the card's or ring's own
    // changes.
    var pageWatch = new MutationObserver(function (records) {
        for (var i = 0; i < records.length; i++) {
            var t = records[i].target;
            if (t !== card && t !== ring && !(card && card.contains(t))) { soon(); return; }
        }
    });

    function watch(el) {
        if (sizeWatch && target) sizeWatch.unobserve(target);
        target = el;
        if (sizeWatch && target) sizeWatch.observe(target);
    }

    function onKey(e) {
        if (e.key !== 'Escape' || !card || !owner) return;
        e.preventDefault();
        e.stopImmediatePropagation();
        owner.invokeMethodAsync('Close').catch(function () { /* the circuit has gone */ });
    }

    function listen(on) {
        var how = on ? 'addEventListener' : 'removeEventListener';
        window[how]('scroll', soon, { capture: true, passive: true });
        window[how]('resize', soon);
        window[how]('keydown', onKey, true);
        if (on) {
            pageWatch.observe(document.body, { childList: true, subtree: true, attributes: true, attributeFilter: ['class', 'style', 'hidden'] });
            if (sizeWatch) sizeWatch.observe(card);
        } else {
            pageWatch.disconnect();
            if (sizeWatch) sizeWatch.disconnect();
        }
    }

    return {
        // Which of the selectors match a control that's shown now.
        present: function (selectors) {
            return (selectors || []).map(function (s) { return !!find(s); });
        },

        // A step: its card and ring, the control's selector, and the component to tell when Escape closes it. The
        // control is brought into view if it isn't, and the card takes focus so the step is read out.
        show: function (cardEl, ringEl, sel, dotnet) {
            var first = !card;
            card = cardEl; ring = ringEl; selector = sel; owner = dotnet;
            if (first) listen(true);
            watch(find(sel));
            if (target) {
                var r = target.getBoundingClientRect(), top = high();
                if (r.top < top || r.bottom > window.innerHeight) {
                    var tall = r.height > (window.innerHeight - top) * 0.6;
                    target.scrollIntoView({ block: tall ? 'start' : 'center', inline: 'nearest', behavior: reduced() ? 'auto' : 'smooth' });
                }
            }
            place();
            try { card.focus({ preventScroll: true }); } catch (e) { /* no-op */ }
        },

        // The guide closed (or its page left): nothing watched any more, and focus back on its button when given.
        stop: function (opener) {
            if (card) listen(false);
            if (frame) cancelAnimationFrame(frame);
            frame = 0;
            card = ring = selector = owner = null;
            watch(null);
            if (opener && opener.isConnected) { try { opener.focus(); } catch (e) { /* no-op */ } }
        }
    };
})();
