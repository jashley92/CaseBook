using System.Diagnostics;
using System.Text.Json;
using AwesomeAssertions;
using Xunit;

namespace IncidentManager.UnitTests;

/// <summary>
/// BUG-726: a popout closing when it's done with (wwwroot/js/popout.js), run in Node over a small stand-in for the page.
/// The account menu and Recent activity stayed open after Tab moved focus out of them; the Record's View menu heard
/// Escape only with focus inside it, and a case's More on a phone didn't close on Escape or a tap elsewhere at all. Now
/// Escape anywhere, a press outside or focus outside closes it, and that Escape is the popout's alone.
/// </summary>
public class PopoutScriptTests
{
    private static string Root()
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
            if (File.Exists(Path.Combine(dir.FullName, "IncidentManager.sln"))) return dir.FullName;
        throw new InvalidOperationException("Couldn't find the repo root (IncidentManager.sln).");
    }

    // The page: a window and a document whose listeners are called as a browser calls them (the window's captured ones,
    // then the document's, then the page's own as the key bubbles up) until one stops it. The page's own keydown stands
    // for keymap.js. Two popouts, each an element holding its button and panel, and an element outside both.
    private const string Page = """
        const vm = require('vm'), fs = require('fs');
        const on = { window: [], capture: [], bubble: [] };
        const add = list => (type, f, capture) => list(capture).push({ type, f });
        const remove = list => (type, f, capture) => { const l = list(capture), i = l.findIndex(x => x.type === type && x.f === f); if (i >= 0) l.splice(i, 1); };
        global.window = global;
        global.addEventListener = add(() => on.window);
        global.removeEventListener = remove(() => on.window);
        global.document = { addEventListener: add(c => c ? on.capture : on.bubble), removeEventListener: remove(c => c ? on.capture : on.bubble) };
        vm.runInThisContext(fs.readFileSync(process.argv[2], 'utf8'));

        const heard = [];
        document.addEventListener('keydown', e => heard.push('page:' + e.key));
        function holder(name) {
            const button = { isConnected: true, focus() { heard.push(name + ':focus'); } };
            const h = { button, kids: [button, {}], attrs: {} };
            h.contains = x => x === h || h.kids.includes(x);
            h.hasAttribute = n => n in h.attrs;
            h.setAttribute = (n, v) => { h.attrs[n] = v; };
            h.removeAttribute = n => { delete h.attrs[n]; };
            return h;
        }
        const a = holder('a'), b = holder('b'), outside = {};
        const watch = (h, name) => imPopout.watch(h, h.button, { invokeMethodAsync: m => { heard.push(name + ':' + m); return Promise.resolve(); } });
        function fire(type, props) {
            let stopped = false;
            const e = Object.assign({ type, isComposing: false, preventDefault() { e.prevented = true; }, stopImmediatePropagation() { stopped = true; } }, props);
            for (const list of [on.window, on.capture, on.bubble])
                for (const l of list.slice()) { if (stopped) return e; if (l.type === type) l.f(e); }
            return e;
        }
        const listening = () => on.window.length + on.capture.length;
        const out = {};
        const step = (name, f) => { heard.length = 0; f(); out[name] = { heard: heard.slice(), listening: listening() }; };

        let id;
        step('escapeOutside', () => { watch(a, 'a'); fire('keydown', { key: 'Escape', target: outside }); });
        step('nextEscape', () => fire('keydown', { key: 'Escape', target: outside }));
        step('escapeInside', () => { watch(a, 'a'); fire('keydown', { key: 'Escape', target: a.kids[1] }); });
        step('otherKey', () => { watch(a, 'a'); fire('keydown', { key: 'j', target: outside }); });
        step('pressInside', () => fire('pointerdown', { target: a.kids[0] }));
        step('focusInside', () => fire('focusin', { target: a.kids[1] }));
        step('pressOutside', () => fire('pointerdown', { target: outside }));
        step('focusOutside', () => { watch(a, 'a'); fire('focusin', { target: outside }); });
        step('unwatched', () => { id = watch(a, 'a'); imPopout.unwatch(id); imPopout.unwatch(id); fire('keydown', { key: 'Escape', target: outside }); });
        step('twoOpen', () => { watch(a, 'a'); watch(b, 'b'); fire('keydown', { key: 'Escape', target: outside }); });
        step('thenTheFirst', () => fire('keydown', { key: 'Escape', target: outside }));
        let tabindex;
        step('pressOnBarePart', () => { id = watch(a, 'a'); tabindex = a.attrs.tabindex; fire('pointerdown', { target: a }); fire('focusin', { target: a }); });
        imPopout.unwatch(id);
        out.tabindex = { heard: ['open:' + tabindex, 'closed:' + a.attrs.tabindex], listening: listening() };
        console.log(JSON.stringify(out));
        """;

    private sealed record Step(string[] Heard, int Listening);

    private static async Task<Dictionary<string, Step>> Run()
    {
        var script = Path.Combine(Path.GetTempPath(), "im-popout-test-" + Guid.NewGuid().ToString("N") + ".js");
        await File.WriteAllTextAsync(script, Page);
        try
        {
            var psi = new ProcessStartInfo("node", [script, Path.Combine(Root(), "src", "IncidentManager.Web", "wwwroot", "js", "popout.js")])
            {
                RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false,
            };
            Process p;
            try { p = Process.Start(psi)!; }
            catch (System.ComponentModel.Win32Exception ex) { throw new InvalidOperationException("This test needs Node.js (node) on the PATH.", ex); }
            using (p)
            {
                var stderr = p.StandardError.ReadToEndAsync();
                var stdout = await p.StandardOutput.ReadToEndAsync();
                p.WaitForExit(60_000).Should().BeTrue("node finishes");
                p.ExitCode.Should().Be(0, "the script ran: {0}", await stderr);
                return JsonSerializer.Deserialize<Dictionary<string, Step>>(stdout, JsonSerializerOptions.Web)!;
            }
        }
        finally { File.Delete(script); }
    }

    [Fact]
    public async Task Escape_anywhere_on_the_page_closes_the_open_popout_and_the_page_doesnt_hear_it()
    {
        var said = await Run();

        said["escapeOutside"].Should().BeEquivalentTo(new Step(["a:Dismiss", "a:focus"], 0), "focus outside it: it closes, focus goes back to its button, and keymap.js doesn't hear that Escape");
        said["nextEscape"].Should().BeEquivalentTo(new Step(["page:Escape"], 0), "the next Escape is the page's again");
        said["escapeInside"].Should().BeEquivalentTo(new Step(["a:Dismiss", "a:focus"], 0), "focus in it: the same");
        said["otherKey"].Heard.Should().Equal(["page:j"], "other keys are the page's as ever");
    }

    [Fact]
    public async Task A_press_or_focus_outside_closes_it_and_inside_leaves_it_open()
    {
        var said = await Run();

        said["pressInside"].Should().BeEquivalentTo(new Step([], 3), "its button and its panel are part of it");
        said["focusInside"].Should().BeEquivalentTo(new Step([], 3));
        said["pressOutside"].Should().BeEquivalentTo(new Step(["a:Dismiss"], 0), "a click elsewhere closes it, focus staying where it went");
        said["focusOutside"].Should().BeEquivalentTo(new Step(["a:Dismiss"], 0), "so does Tab out of it");
    }

    [Fact]
    public async Task A_press_on_a_part_that_takes_no_focus_leaves_it_open()
    {
        var said = await Run();

        said["pressOnBarePart"].Should().BeEquivalentTo(new Step([], 3), "focus goes to the holder, which is part of it");
        said["tabindex"].Heard.Should().Equal(["open:-1", "closed:undefined"], "it takes focus (out of the Tab order) only while open");
    }

    [Fact]
    public async Task The_last_opened_takes_the_Escape_and_a_closed_one_stops_listening()
    {
        var said = await Run();

        said["unwatched"].Should().BeEquivalentTo(new Step(["page:Escape"], 0), "a popout closed another way stops listening (twice is harmless)");
        said["twoOpen"].Should().BeEquivalentTo(new Step(["b:Dismiss", "b:focus"], 3), "the one opened last closes first");
        said["thenTheFirst"].Should().BeEquivalentTo(new Step(["a:Dismiss", "a:focus"], 0));
    }
}
