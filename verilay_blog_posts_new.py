"""Blog posts published from December 2026 on, newest first. app.py puts these at the top of BLOG_POSTS.

They live here, not in app.py, so app.py doesn't keep growing (the no-bloat rule, test_file_size_ratchet.py). Each post
is the same kind of dict as the ones in app.py's BLOG_POSTS. Series posts use the slug reserved in
verilay_blog_series.py.
"""

_TD = 'style="padding:6px 10px;border-bottom:0.5px solid #f0efec;vertical-align:top"'
_TH = 'style="text-align:left;padding:6px 10px;border-bottom:1px solid #e8e6e0"'
_A = 'style="color:#534AB7" rel="noopener"'

POSTS = [
    {
        "slug": "why-ai-builders-leave-the-database-open",
        "title": "Supabase RLS Explained: Is Your Database Open?",
        "seo_title": "Supabase RLS Explained: Is Your Database Open?",
        "date": "December 16, 2026",
        "category": "Guide",
        "excerpt": "Supabase RLS explained in plain English: why AI-built apps leave the database open, what 'RLS disabled in public' means, and how to check your app for free.",
        "medium_url": None,
        "read_time": "7 min read",
        "featured": False,
        "body": f"""
<p><em>Building AI Apps Like an Engineer, part 5: the open database. Why AI-built apps so often leave their database readable by anyone, what "row level security" really means, and how to check yours in five minutes.</em></p>
<p>In the earlier parts of this series, our example was a food delivery app: customers order food, we store their names, addresses, phone numbers and order history, and each restaurant sees only its own orders.</p>
<p>That last sentence, "each restaurant sees only its own orders", sounds obvious. But in many AI-built apps it isn't true. And the reason is one setting most people have never heard of.</p>
<h2>Why your app's key is in the page (and that's normal)</h2>
<p>Apps built with Lovable, Bolt and many others use <strong>Supabase</strong> as their database. Your app talks to Supabase directly from the visitor's browser, and to do that it needs a key. That key, the <strong>public key</strong> (Supabase calls it the anon or publishable key), sits inside your app's code, where anyone can see it.</p>
<p>That's by design. The key isn't the lock. It's more like the shop's front door: everyone can walk in. <strong>What stops strangers reaching the stockroom is a different thing: the database's own rules.</strong></p>
<h2>What row level security (RLS) means, in plain English</h2>
<p><strong>Row level security</strong> is a set of rules that sit inside the database and decide, row by row, who can see or change what. For our app:</p>
<ul>
<li>A customer can see <strong>their own</strong> orders, not anyone else's.</li>
<li>A restaurant can see the orders <strong>for that restaurant</strong>.</li>
<li>Someone who isn't signed in can see <strong>no orders at all</strong>.</li>
</ul>
<p>With RLS <strong>on</strong> and good rules in place, it doesn't matter that the key is public. The database checks every request against the rules.</p>
<p>With RLS <strong>off</strong>, there are no rules. Anyone who has the public key (that's anyone who opens your app) can ask the database directly for everything.</p>
<h2>The same request, two different answers</h2>
<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:12px;margin:1rem 0 .5rem">
<div style="background:#fff;border:1.5px solid #F7C1C1;border-radius:12px;padding:1rem 1.1rem">
<div style="display:flex;align-items:center;gap:8px;font-weight:700;margin-bottom:.6rem"><svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="#A32D2D" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 7.5-2"/></svg>No database rules (RLS off)</div>
<p style="margin:0 0 .5rem;font-size:14px">1. Someone opens your app. The public key is in the page, by design.</p>
<p style="margin:0 0 .7rem;font-size:14px">2. They skip your app and ask the database directly: "give me all orders".</p>
<p style="margin:0;padding:.6rem .7rem;border-radius:8px;background:#FCEBEB;color:#A32D2D;font-weight:700;font-size:14px">Every customer's name, address and orders come back.</p>
</div>
<div style="background:#fff;border:1.5px solid #9FE1CB;border-radius:12px;padding:1rem 1.1rem">
<div style="display:flex;align-items:center;gap:8px;font-weight:700;margin-bottom:.6rem"><svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="#085041" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/></svg>Database rules on (RLS on)</div>
<p style="margin:0 0 .5rem;font-size:14px">1. Someone opens your app. The public key is in the page, by design.</p>
<p style="margin:0 0 .7rem;font-size:14px">2. They skip your app and ask the database directly: "give me all orders".</p>
<p style="margin:0;padding:.6rem .7rem;border-radius:8px;background:#E1F5EE;color:#085041;font-weight:700;font-size:14px">Only their own orders come back. Signed out: nothing.</p>
</div>
</div>
<p class="note" style="font-size:13px;color:#6b6966">Simplified illustration. In Supabase this is called row level security; other databases have similar rules. <a href="#check-your-app">How to check yours</a>.</p>
<p>The scary part: <strong>your app still looks completely normal.</strong> Your pages only show each customer their own orders, because your app's code filters them. But the database itself will hand everything to anyone who asks it directly.</p>
<h2>Does this really happen? Yes, though less than it used to</h2>
<p>It's not just theory. In 2025, a security researcher found that apps built with a popular AI builder were letting strangers read or change database tables because of missing or weak rules; it was recorded as an official, critical vulnerability (<a href="https://nvd.nist.gov/vuln/detail/CVE-2025-48757" target="_blank" {_A}>CVE-2025-48757</a>, covering versions up to April 2025). Independent researchers have reported similar open tables in other AI-built apps since.</p>
<p>To be fair to the builders, they've responded. As of December 2026, according to their own documentation:</p>
<ul>
<li><strong>Lovable</strong> has a built-in Security view whose basic scan checks row level security rules, and it can automatically fix common rule problems while it builds. Its docs also note that a clean result isn't a guarantee. (<a href="https://docs.lovable.dev/features/security" target="_blank" {_A}>Lovable docs</a>)</li>
<li><strong>Bolt</strong> has a Security Audit that flags missing row level security and overly open rules, with an "Ask Bolt to fix" button. (<a href="https://support.bolt.new/cloud/database/security" target="_blank" {_A}>Bolt docs</a>)</li>
<li><strong>Supabase</strong> shows a Security Advisor warning, and in 2026 stopped making new tables reachable automatically (more on that below).</li>
</ul>
<p>Builders change these features often, so check your own builder's settings.</p>
<h2>Why databases still end up open</h2>
<p>Even with those checks, open databases still happen. From what I've seen while building Verilay, it's usually one of these:</p>
<ol>
<li><strong>The app was built before these checks existed,</strong> and nobody has looked since.</li>
<li><strong>The warning was there but never acted on,</strong> or the scan was never run.</li>
<li><strong>The AI opened things up to make something work.</strong> A page fails because the database refuses a request, so the rule gets loosened. The error disappears; so does the protection.</li>
<li><strong>A rule exists, but it's too wide,</strong> for example "anyone can read" on a table with personal details. A simple "is row level security on?" check passes, but the data is still exposed. This is the one checks most easily miss.</li>
<li><strong>The full-access key is in the page.</strong> Supabase has a second key, the <strong>service role key</strong>, which skips every row level security rule. It belongs only on a server. If it ends up in your app's browser code, anyone can copy it, and your rules no longer matter at all.</li>
</ol>
<p>None of this shows up when you click around your own app. Everything works. That's exactly why it's easy to miss.</p>
<h2>"RLS disabled in public": what that warning means</h2>
<p>If you open your Supabase project, you may have seen this in <strong>Advisors &rarr; Security</strong>: <em>"RLS disabled in public"</em>.</p>
<p>It means a table in your database's main ("public") area has no row level security. Supabase treats this as an <strong>error</strong>, its highest level, and its own explanation is blunt: <em>"Publicly exposing full CRUD to the internet is a critically unsafe configuration."</em> (<a href="https://supabase.github.io/splinter/0013_rls_disabled_in_public" target="_blank" {_A}>Supabase linter</a>) "CRUD" means create, read, update and delete: anyone could read, change or delete those rows.</p>
<p><strong>Don't silence it the quick way.</strong> Adding a rule that lets everyone in (in Supabase, a policy using <code>true</code>) makes the warning go away but leaves the door open. Supabase's linter flags that separately as an overly permissive policy.</p>
<h2>Something changed in 2026</h2>
<p>Supabase has been tightening the defaults. According to its own changelog (28 April 2026), new tables are <strong>no longer automatically reachable</strong> through its API: the change became the default for new projects from 30 May 2026 and was scheduled for all existing projects from 30 October 2026. Supabase also notes that tables that already existed keep their current access. (<a href="https://supabase.com/changelog/45329-breaking-change-tables-not-exposed-to-data-and-graphql-api-automatically" target="_blank" {_A}>Supabase changelog</a>)</p>
<p>So newer apps are safer by default, but <strong>apps built before that, and tables an AI deliberately opened up, can still be wide open.</strong> Builders and platforms change these things often, so check your own project rather than relying on a default.</p>
<h2 id="check-your-app">How to check your app (about 5 minutes)</h2>
<ol>
<li><strong>Open Supabase &rarr; Advisors &rarr; Security.</strong> Any "RLS disabled in public" error? Write down the table names.</li>
<li><strong>Open Table Editor</strong> and look at each table that holds personal data (users, profiles, orders, addresses, messages). Is RLS shown as enabled?</li>
<li><strong>For each table, ask: who should see these rows?</strong> Only the owner? Only staff? Nobody signed out? If a rule says "everyone", ask why.</li>
<li><strong>Ask your AI builder for a plain-English review,</strong> for example: <em>"List every database table, whether RLS is on, and in one sentence who each rule lets read and change the rows. Don't change anything yet."</em></li>
<li><strong>Or run a free check:</strong> Verilay reads your app's code and database rules and flags open tables in plain English, with no sign-up. Paste your GitHub link at <a href="https://verilay.dev">verilay.dev</a>.</li>
</ol>
<p><strong>If something is open:</strong> fix one table at a time. Turn RLS on, add a rule that matches who should see the rows, then test that your app still works, signed in and signed out.</p>
<h2>The engineering lesson</h2>
<p>Engineers call this <strong>"never trust the browser."</strong> Anything that runs in the visitor's browser (your app's pages, buttons and filters) can be skipped. The real protection has to live on the server side: here, in the database's own rules. <strong>If the database would hand the data to a stranger who asks directly, the app isn't safe, however it looks.</strong></p>
<p><em>Next in the series: "It works" vs "it's done". Earlier parts: <a href="/blog/building-ai-apps-like-an-engineer-start-here">Start here</a>, <a href="/blog/plain-english-glossary-for-ai-app-builders">the plain-English glossary</a> and <a href="/blog/ai-builder-rules-file">the rules file</a>.</em></p>
""",
    },
    {
        "slug": "free-security-check-as-you-build",
        "title": "Security Check in Lovable and Cursor (MCP Beta)",
        "seo_title": "Security Check in Lovable and Cursor (MCP Beta)",   # was "Is Your App Safe? ..." until 19 Dec 2026: clashed with the 17 Oct post
        "date": "December 14, 2026",
        "category": "Build",
        "excerpt": "Check your app's security at every step of the build, inside Lovable, Bolt, Replit or Cursor via MCP. Free during the beta. Plain English, you approve every fix.",
        "medium_url": None,
        "read_time": "5 min read",
        "featured": True,   # pinned 14 Dec (Moses), was the 17 Oct post
        "body": f"""
<p><em>Most people check their app's security once, at the end, if at all. With Verilay connected to your AI builder, you can check at every step, and your AI fixes problems with your OK.</em></p>
<h2>The problem: checking only at the end</h2>
<p>When you build with an AI tool, the app grows fast. A sign-in page here, a payment button there, a database table, an AI chat. Each step adds something that could go wrong: a page anyone can open, a key in the wrong place, a check that only happens in the browser.</p>
<p>Most people check once, just before launch, if at all. By then the problems are tangled together, and fixing one can break another.</p>
<p><strong>What if your app was checked at every step instead?</strong></p>
<h2>You're not alone in worrying</h2>
<p>Even professional developers don't fully trust the code AI writes, and the numbers show why:</p>
<ul>
<li><strong>94% of developers don't fully trust that AI-generated code is correct, yet only 39% always check it</strong> before using it, according to Sonar's developer survey (November 2026). In its January 2026 survey the figures were 96% and 48%, so checking is going <em>down</em> while AI writes more of the code. (<a href="https://www.sonarsource.com/blog/ai-coding-trust-gap/" target="_blank" {_A}>Sonar</a>)</li>
<li><strong>Nearly 4 in 10 AI coding tasks still fail security testing.</strong> Veracode's October 2026 tests of AI models found an average security pass rate of 62%, its first real improvement since 2025, with the weakest models passing only 44-50%. (<a href="https://veracode.com/press-release/veracode-finds-first-meaningful-gain-in-ai-code-security-since-2025-as-average-pass-rate-hits-62" target="_blank" {_A}>Veracode</a>)</li>
<li><strong>More developers distrust AI accuracy (46%) than trust it (33%),</strong> according to Stack Overflow's 2025 developer survey. (<a href="https://stackoverflow.blog/2025/12/29/developers-remain-willing-but-reluctant-to-use-ai-the-2025-developer-survey-results-are-here/" target="_blank" {_A}>Stack Overflow</a>)</li>
</ul>
<p><em>(Sonar and Veracode sell code-checking tools, so keep that in mind, but their findings line up with each other and with Stack Overflow's.)</em></p>
<p>If people who write code for a living feel this way, it's no surprise that people building their first app with AI do too. At an AI summit I attended this December, I met several builders with the same worry: <em>"It works, but is it safe?"</em> That question is exactly why I built Verilay, and why I wanted it to work while you build, not just at the end.</p>
<h2>Now you can check as you build</h2>
<p>Most AI builders can now connect to outside tools while they build. This is called <strong>MCP</strong> (Model Context Protocol), or "custom connectors". It's a common way for AI tools to talk to each other.</p>
<p>Verilay now works this way. Once connected, you can ask your AI builder:</p>
<blockquote><p>Check my app with Verilay.</p></blockquote>
<p>And this happens:</p>
<ol>
<li><strong>Verilay checks your app</strong> and explains what it finds in plain English, most serious first.</li>
<li><strong>Your AI explains each problem to you</strong> and checks it's real in your app.</li>
<li><strong>It offers to fix one thing at a time.</strong> Nothing changes without your OK.</li>
<li><strong>It checks again</strong> to confirm the fix worked.</li>
</ol>
<p>You stay in charge. Verilay only reads and reports; your AI builder does the fixing, with your agreement.</p>
<h2>What it looked like on a test app</h2>
<p>I tried it inside Lovable on a test app of mine. Verilay gave it an <strong>F</strong>: a few serious problems, including a sign-in check that could be fooled. Lovable's AI explained the problem, even remembering why it had written the code that way, and asked before changing anything. I said yes.</p>
<p>Then I asked it to check again. The sign-in problem was gone, and the grade went from <strong>F to D</strong>, with serious problems down from 6 to 3. The remaining ones were still on the list, ready to fix one by one.</p>
<p>That's the whole idea: <strong>check, fix, check again</strong>, without leaving your builder.</p>
<h2>It also tells you which version it checked</h2>
<p>One thing I learned while testing: your builder doesn't always save your latest changes to GitHub straight away. So every Verilay answer says exactly <strong>which version it checked</strong>, and warns you if that version is old. If you've made changes since, save them and check again.</p>
<h2>Which builders work?</h2>
<p>Any builder that supports custom MCP connectors. As of December 2026, according to each builder's own documentation, that includes <strong>Lovable, Bolt, Replit, v0, Base44, Cursor, GitHub Copilot and Claude</strong>. Builders change their features often, so check your builder's own settings if something looks different.</p>
<h2>The honest limits (it's a beta)</h2>
<ul>
<li><strong>Access is on request.</strong> You ask, and I send you a personal link.</li>
<li><strong>Public GitHub repos only, for now.</strong> Private repos are planned.</li>
<li><strong>5 free checks a month</strong> during the beta.</li>
<li><strong>The free check reads up to 25 files,</strong> so bigger apps are only partly checked, and it tells you how much it read.</li>
<li><strong>It reads your code; it doesn't attack your app.</strong> It's an automated check, not a penetration test or a full security audit. A clean result means Verilay's checks pass, not a promise that your app is safe.</li>
<li><strong>It's an extra, independent check</strong> alongside your builder's own security tools, not a replacement.</li>
</ul>
<h2>How to try it</h2>
<ol>
<li>Read <a href="/mcp">how Verilay MCP works</a> and the <a href="/mcp/terms">terms</a>.</li>
<li><strong>Ask for access</strong> on that page. I'll email you a personal link.</li>
<li>Add it to your builder as a custom MCP connector, connect your app to GitHub, and ask: <em>"Check my app with Verilay."</em></li>
</ol>
<p>It's free during the beta. I'd love your honest feedback, good or bad.</p>
""",
    },
    {
        "slug": "how-i-test-verilay",
        "title": "How Accurate Is AI Code Review? How I Test Mine",
        "seo_title": "How Accurate Is AI Code Review? How I Test Mine",
        "date": "December 10, 2026",
        "category": "Story",
        "excerpt": "How accurate is AI code review? How I test my checker on practice apps, why false alarms matter as much as misses, and why it reads code instead of attacking.",
        "medium_url": None,
        "read_time": "6 min read",
        "featured": False,
        "body": f"""
<p><em>A security checker that cries wolf is as useless as one that misses things. Here's how I test mine, why it reads your code instead of attacking your app, and the time the test caught my own mistake.</em></p>
<p>When I started building Verilay, one question kept coming back to me. Verilay tells people whether their app is safe. But how do <em>I</em> know Verilay is right?</p>
<p>An AI reads your code and writes a report. It sounds confident. But confidence isn't accuracy. A checker can go wrong in two ways, and both hurt:</p>
<ul>
<li><strong>It misses a real problem.</strong> You launch, thinking you're safe.</li>
<li><strong>It raises a false alarm.</strong> You spend an evening "fixing" something that was fine, or worse, you stop trusting the report and ignore the next warning, the real one.</li>
</ul>
<p>So I had to find a way to check the checker.</p>
<h2>Practice apps: mistakes I planted on purpose</h2>
<p>I built a set of small practice apps. Each one is built the way AI builders usually build things, and most of them come in pairs:</p>
<ul>
<li><strong>One with a single deliberate mistake.</strong> The kind I see in real AI-built apps: a door left open, a check that's missing, a key in the wrong place.</li>
<li><strong>A "done right" twin.</strong> The same app, with the mistake fixed properly.</li>
</ul>
<p>The pairs are the important part. The first app tests whether Verilay <strong>finds</strong> the problem. The twin tests whether Verilay <strong>stays quiet</strong> when there's nothing to find. A checker that flags everything would pass the first test and fail the second.</p>
<p>Before I change how Verilay finds problems, every practice app gets scanned, twice each, through the real site, the same way you'd scan your app. Then each report is marked: was the planted problem found? Was anything flagged that shouldn't have been? Was the grade fair?</p>
<p>Today there are 34 practice apps, covering the builders and languages people actually scan with.</p>
<h2>Why false alarms count as much as misses</h2>
<p>Most people judge a security tool by what it catches. I count false alarms just as carefully, and publish both.</p>
<p>Here's why. Imagine a smoke alarm that goes off every time you make toast. Within a week, you take the battery out. Then the real fire comes.</p>
<p>A report full of false alarms trains you to ignore reports. So every time Verilay raised something that wasn't really a problem, I added a practice app for exactly that case and made it part of the test. The latest check: <strong>1 false alarm out of 44 chances</strong>. You can see the current numbers on the <a href="/how-we-test" target="_blank" rel="noopener" style="color:#534AB7">How we test Verilay</a> page.</p>
<h2>The time the test caught me</h2>
<p>My latest check came back with a score I didn't expect: one planted problem "missed".</p>
<p>I looked closer. Verilay <em>had</em> found it, on both scans: a risky package, reported clearly. The problem was my answer sheet. I'd written it to expect the package's <strong>name</strong>, and the free scan deliberately shows <strong>how many</strong> risky packages there are, not their names. My test was wrong, not Verilay.</p>
<p>I fixed the answer sheet. But I kept the published score as it was: 41 of 42. Re-marking your own exam after you've seen the result is exactly the kind of thing a test exists to stop. The honest number stays, with the honest explanation.</p>
<h2>A guard at the door for every update</h2>
<p>The practice apps test how Verilay <em>thinks</em>. There's a second, quicker check for everything else.</p>
<p>Every time I update Verilay, a set of automatic tests runs on a separate computer before anything reaches you. If any test fails, the update doesn't go live, and the site keeps running the last version that worked.</p>
<p>It earned its keep within days. I made a change, and the guard refused it: one of my own tests was checking the wrong number. The site stayed exactly as it was until I'd fixed it. Nobody using Verilay ever saw the mistake.</p>
<p>That's the point of a guard. It doesn't trust me either.</p>
<h2>Why Verilay reads your code instead of attacking your app</h2>
<p>Some security tools test an app by attacking it: they run it and try to break in, the way a criminal would. That has real value, and good companies do it.</p>
<p>Verilay does something different, on purpose. It <strong>reads your code</strong> and explains what it finds. Here's why I chose that:</p>
<ul>
<li><strong>It works before you launch.</strong> You don't need a live app, real users or real data to find out the door is open.</li>
<li><strong>It never touches your real app.</strong> No one tries anything on your live site or your database. Nothing can go wrong because of the check itself.</li>
<li><strong>It doesn't need your secrets.</strong> No passwords, no keys, no access to your accounts. Just your code.</li>
<li><strong>It's fast and cheap enough to be free.</strong> A scan takes a few minutes.</li>
</ul>
<p>The trade-off: reading code tells you a problem is <em>likely</em>, not that someone has <em>proved</em> it. So for the serious findings, every Verilay report includes a <strong>"Check it yourself"</strong> section: safe steps you can follow on your own app to see the problem with your own eyes. You get the proof, on your terms, without anyone attacking anything.</p>
<h2>What I've learned</h2>
<ul>
<li><strong>Confidence isn't accuracy.</strong> An AI that sounds sure still needs checking. That's true for Verilay, and it's true for the AI that builds your app.</li>
<li><strong>Test the quiet cases too.</strong> "Did it find the problem?" is only half the question. "Did it leave the good code alone?" is the other half.</li>
<li><strong>Publish your numbers, including the bad ones.</strong> Trust comes from showing the work, not from saying "trust me".</li>
</ul>
<p>If you build with AI, the same ideas work for you: check that the AI's "done" is really done (<a href="/blog/fix-it-with-ai-how-do-you-know-it-worked">Part 4 of Fix It With AI</a> is all about that), and get an outside opinion before you launch.</p>
<p><em>Want to see what Verilay finds in your app? <a href="https://verilay.dev">Run a free scan on verilay.dev</a>. No sign-up, and it reads your code without touching your app.</em></p>
""",
    },
    {
        "slug": "fix-it-with-ai-how-do-you-know-it-worked",
        "title": "Fix It With AI, Part 4: How Do You Know It Worked?",
        "seo_title": "How to Check an AI Fix Really Worked (Lovable, Replit, Bolt)",
        "date": "December 9, 2026",
        "category": "Guide",
        "excerpt": "Your AI says the bug is fixed. Is it? How to get proof the problem is gone and nothing else broke, with a copy-paste prompt.",
        "medium_url": None,
        "read_time": "7 min read",
        "featured": False,
        "body": f"""
<p><em>Your AI builder says "Done!". That's a claim, not proof. What real proof looks like, and how to get it in ten minutes.</em></p>
<p>In <a href="/blog/fix-it-with-ai-one-fix-at-a-time">Part 3</a> you made one change, with an undo point. The AI comes back with its favourite word:</p>
<p><em>"Done! I've fixed the issue."</em></p>
<p>Here's the uncomfortable part. <strong>That sentence isn't proof.</strong> It tells you what the AI <em>meant</em> to do. It doesn't tell you whether the problem is really gone, or whether something else quietly stopped working along the way.</p>
<p>I learned this the slow way. More than once I read "fixed!", moved on, and found out days later that the fix only covered one of the places the problem lived. Or that the page loaded fine, but the thing behind it didn't.</p>
<h2>Three questions every fix has to answer</h2>
<p>Take a bookings app. The scan said: <em>a signed-in user can open someone else's booking by changing the number in the address.</em> The AI says it's fixed. Before you believe it, you want answers to three questions:</p>
<p><strong>1. Is the problem actually gone?</strong> Not "did the code change", but "can the wrong person still do the wrong thing?"</p>
<p><strong>2. Did anything else break?</strong> The fix touched how bookings are loaded. Can the <em>right</em> person still see <em>their own</em> booking? Can they still cancel it?</p>
<p><strong>3. Is it gone everywhere?</strong> Problems like this rarely live in one place. If the booking page was open, what about the edit page, the cancel button, the receipt?</p>
<p>"Done!" answers none of these. Proof answers all three.</p>
<h2>What proof looks like (and what it doesn't)</h2>
<table style="width:100%;border-collapse:collapse;margin:1rem 0;font-size:14px">
<tr><th {_TH}>Not proof</th><th {_TH}>Proof</th></tr>
<tr><td {_TD}>"Done!" or "This should fix it"</td><td {_TD}>You tried the thing that used to work for the wrong person, and now it's refused</td></tr>
<tr><td {_TD}>"I updated the code"</td><td {_TD}>The AI shows exactly what changed, file by file, and you can see it's the place the report named</td></tr>
<tr><td {_TD}>The page still loads</td><td {_TD}>You did the main things a real user does (sign in, book, cancel) and they all still work</td></tr>
<tr><td {_TD}>"I also checked the other pages"</td><td {_TD}>It names the other pages it checked, and how</td></tr>
<tr><td {_TD}>No error messages</td><td {_TD}>A before-and-after: a screenshot of the problem, then a screenshot of it refused</td></tr>
</table>
<p>The pattern: <strong>proof is something you can see or repeat, not something you're told.</strong></p>
<h2>Even Anthropic found that passing tests isn't proof</h2>
<p>This lesson isn't just for small apps. In November 2026, Anthropic wrote about moving its Messages API, the system behind the Claude API, from Python to Rust, with Claude writing the first version of its core in about a week. In April, the new version passed about 98% of its tests. But when the team compared it with the old version on real traffic, only about a quarter of inputs matched. When they audited the tests they had carried over, they found them weakened in more than 100 places. (<a href="https://www.anthropic.com/research/migrating-api-to-rust" target="_blank" {_A}>Anthropic</a>, 25 November 2026)</p>
<p>Their conclusion: "Verification is the new bottleneck." Passing tests told them very little. Checking against real traffic, with engineers reviewing fixes before they went live, is what got them there.</p>
<p>If a team that builds AI needs real-world proof for AI-written code, so do the rest of us.</p>
<h2>The ten-minute proof check</h2>
<p><strong>1. Repeat the original problem.</strong> Do exactly what the report said someone could do. For our bookings app: sign in as a second test account and open the first account's booking address. Before the fix, it opened. Now you should see an error or an empty page. Every finding in a Verilay report has a <em>"Check it yourself"</em> section with safe steps like these. Use the same steps before and after.</p>
<p><strong>2. Do what a normal user does.</strong> Sign in, make a booking, see it, cancel it. Two minutes. This is where "it's fixed, but now nobody can see their bookings" gets caught.</p>
<p><strong>3. Check the neighbours.</strong> Try the same trick on the pages next to it: edit, cancel, the receipt. If the fix was only on one page, this is where you'll find out.</p>
<p><strong>4. Take two screenshots.</strong> One of the problem before, one of it refused after. It takes seconds, and it's the best answer to "are you sure it's fixed?", from you, a client, or yourself in a month.</p>
<p><strong>5. Write one line down</strong>, like in <a href="/blog/fix-it-with-ai-one-fix-at-a-time">Part 3</a>: what you fixed, what you checked, and the date.</p>
<h2>The "show me" prompt</h2>
<p>Instead of accepting "Done!", ask for the proof directly:</p>
<blockquote style="border-left:3px solid #AFA9EC;margin:1rem 0;padding:.4rem 0 .4rem 1rem;color:#2c2b29"><em>"Thanks. Before I accept this, please show me:<br>
1. Exactly what you changed, file by file, and why each change fixes the problem.<br>
2. How I can repeat the original problem myself, and what I should see now instead.<br>
3. What you checked still works, and how you checked it.<br>
4. Any other places in the app where the same problem could exist, and whether you checked them.<br>
5. What you did NOT check.<br>
Don't change anything else."</em></blockquote>
<p>Number 5 is the one that matters most. A good answer says something like "I didn't test the cancel page" or "I couldn't check the live database". That's honest, and now you know where to look. An answer that claims it checked <em>everything</em> deserves a second look.</p>
<h2>I'm not the only one asking for proof</h2>
<p>When I started this series, "make the AI prove its work" was simply what my own mistakes taught me. It's been good to see people building AI agents arrive at the same place on their own. One example is <strong>Dr Eggbot</strong>, a community template by Lauren Tan on xAI's Grok Bot marketplace, which designs other bots. The coding bots it designs are held to a stricter standard that includes <strong>verified work</strong>: in its own words, work "verified before it is called done". (<a href="https://mcp.so/grok-bot/dr-eggbot-v2" target="_blank" {_A}>the template</a>, checked December 2026)</p>
<p>Different starting points, same conclusion. But notice the limit: even then, it's the AI checking its <em>own</em> work. That's better than nothing, and still not the same as someone else checking.</p>
<h2>Then get an outside check</h2>
<p>The steps above are you checking. The last step is something that doesn't take the AI's word, or yours, for it.</p>
<p><strong>Scan again.</strong> A re-scan is free. When you scan the same app again, Verilay can compare the new report with your earlier one and sort every problem into <strong>"No longer found"</strong>, <strong>"Still there"</strong> and <strong>"New in this scan"</strong>. "New in this scan" is the one to read first: that's where a fix that broke something shows up.</p>
<p>You might notice it says <em>"No longer found"</em>, not <em>"Fixed"</em>. That's deliberate. A scan reads a sample of your files, so "not found this time" is good news, but it isn't a guarantee. If the fix moved the problem to a file the scan didn't read, it would look gone. That's why the ten-minute check above still matters: the scan and your own test catch different things.</p>
<p>Verilay holds itself to the same standard: before every change to how it finds problems, it has to prove it still finds the problems it should, on a set of practice apps. (<a href="/how-we-test" target="_blank" rel="noopener" style="color:#534AB7">How we test Verilay</a>)</p>
<h2>When the proof says "not fixed"</h2>
<p>It happens, and it's fine. It's exactly why you checked.</p>
<p>1. <strong>Undo</strong> to the point you saved before the fix (<a href="/blog/fix-it-with-ai-one-fix-at-a-time">Part 3</a>).<br>
2. Tell the AI what you saw: <em>"I signed in as the second account and could still open the first account's booking at this address. Your fix didn't cover this."</em> Specific beats "it's still broken".<br>
3. Ask it to <strong>explain first</strong> again (<a href="/blog/fix-it-with-ai-understand-before-you-fix">Part 2</a>) before trying a second time.</p>
<p>If the same fix fails twice, that's a signal worth listening to. Which brings us to the last part.</p>
<h2>Next in the series</h2>
<p>Part 5, after the holiday break: <strong>when to stop and ask a human.</strong> Some problems are worth twenty minutes with someone who's seen them before, and knowing which ones saves you days.</p>
<p>How do you check your fixes today? If you have a trick that's saved you, tell me: moses@verilay.dev.</p>
<p><em>Want to see what a fix changed? <a href="https://verilay.dev">Scan your app again on verilay.dev</a>. It's free, and it shows what's no longer found, what's still there, and anything new.</em></p>
""",
    },
    {
        "slug": "ai-builder-rules-file",
        "title": "Building AI Apps Like an Engineer: The Rules File",
        "seo_title": "How to Write a Rules File for Lovable, Replit or Bolt (With a Template)",
        "date": "December 2, 2026",
        "category": "Guide",
        "excerpt": "A rules file tells your AI builder how to work on every change. What to put in it, a copy-paste template, and the one thing it can't do.",
        "medium_url": None,
        "read_time": "7 min read",
        "featured": False,
        "body": f"""
<p><em>Can one short file make an AI builder work the way an engineer would? I tried. The answer is "partly", and the part it can't do matters most.</em></p>
<p>In the <a href="/blog/building-ai-apps-like-an-engineer-start-here">first post</a> of this series I asked a question I've been chewing on since: can one setting make an AI builder follow the engineer's path?</p>
<p>An engineer doesn't start every morning from zero. They know how their team works. Explain before you change things. Don't touch the payment code without asking. Prove it works before you say it's done. That knowledge lives in their head, in code reviews, in a page on the team wiki.</p>
<p>An AI builder has none of that. Every new conversation, it meets your app fresh. It's like hiring a very fast new developer every morning who has never seen your project and forgets everything by the evening.</p>
<p>A <strong>rules file</strong> is the note you leave on that developer's desk.</p>
<h2>What a rules file is</h2>
<p>It's a short set of standing instructions your AI builder reads every time it works on your app. You write it once, and it's included with every request, so you don't have to repeat "please don't change the database without asking" fifty times.</p>
<p>Every major builder has one. They just call it different things:</p>
<table style="width:100%;border-collapse:collapse;margin:1rem 0;font-size:14px">
<tr><th {_TH}>Builder</th><th {_TH}>What it's called</th><th {_TH}>Where you find it</th></tr>
<tr><td {_TD}>Lovable</td><td {_TD}>Instructions (it used to be called Knowledge)</td><td {_TD}>Project settings &rarr; Instructions. There are also workspace and personal ones</td></tr>
<tr><td {_TD}>Replit</td><td {_TD}>replit.md</td><td {_TD}>A file in your project's main folder. Agent creates it for you, and you can edit it</td></tr>
<tr><td {_TD}>Bolt</td><td {_TD}>Project knowledge</td><td {_TD}>Project settings &rarr; Knowledge. There's an account-wide one in Account settings too</td></tr>
<tr><td {_TD}>Claude Code</td><td {_TD}>CLAUDE.md</td><td {_TD}>A file in your project's main folder</td></tr>
</table>
<p>Lovable lets each set of instructions be up to 10,000 characters. (<a href="https://docs.lovable.dev/features/knowledge" {_A}>Lovable docs</a>) That's a lot. As you'll see, you want far less.</p>
<p><strong>A note on dates.</strong> Everything in this table was checked on each builder's own help pages on 1 December 2026. These platforms have changed enormously this year. When I started building with AI in January, the tools looked quite different, and they've kept changing month by month. Even while I was writing this post, I found Lovable's "Knowledge" had been renamed "Instructions". So if a name or a menu doesn't match what you see, trust your builder's own help pages over this post, and tell me so I can update it.</p>
<p>That fast change matters for your rules file too. A rule you wrote months ago was written for an older version of your builder. Some rules may not be needed any more, because the builder now does that by itself. Others may be missing, because the builder can now do things it couldn't before, like changing your database or adding services on its own.</p>
<h2>Where my rules came from</h2>
<p>I didn't write my rules in one go. Almost every rule I have was written the day after something went wrong.</p>
<p>The AI changed three things when I asked for one, so I added: <em>one change at a time.</em> It said a fix was "done" when it had only changed the code, not checked it, so I added: <em>tell me how you checked it.</em> My site went down for about an hour after a change that worked perfectly on my computer but not on the server, so I added a check that runs before every update.</p>
<p>That's the engineer's habit hiding in a rules file: <strong>when something goes wrong, change the process, not just the code.</strong> A rules file is where the AI's process lives.</p>
<h2>What to put in it</h2>
<p>Five short sections. For our food delivery app:</p>
<p><strong>1. What this app is.</strong> Who uses it, and what data it keeps. "Customers order food. We store names, addresses, phone numbers and order history. Restaurants see only their own orders." One paragraph is enough. It tells the AI what's precious before it touches anything.</p>
<p><strong>2. How to work.</strong> The engineer's habits:</p>
<ul>
<li>Before starting, repeat back in a sentence or two what you understood I want. The AI often doesn't know it misunderstood, and this catches it before any code changes.</li>
<li>Before changing anything, explain in plain English what you'll change and what it could break.</li>
<li>One change at a time. (More on that in <a href="/blog/fix-it-with-ai-one-fix-at-a-time">Fix It With AI, Part 3</a>.)</li>
<li>If you're unsure what I mean, ask. Don't guess.</li>
</ul>
<p><strong>3. Never, without asking me first.</strong> The things that hurt if they go wrong:</p>
<ul>
<li>Never put a secret key in code that runs in the browser.</li>
<li>Never switch off row level security on a table, or make a table readable by everyone.</li>
<li>Never delete data, or change how payments or sign-in work, without asking.</li>
</ul>
<p><strong>4. Not your job.</strong> Tell it what to leave alone: pages you didn't mention, new services, code that isn't part of the task. Remember the AI that changed three things when I asked for one? This is the rule for that.</p>
<p><strong>5. What "done" means.</strong> "Tell me exactly how you checked it works, including what happens for a user who <em>shouldn't</em> be allowed to do it."</p>
<h2>A template you can copy</h2>
<p>Paste this into your builder's rules (Lovable Instructions, replit.md, Bolt Project knowledge or CLAUDE.md), then change the first section to describe your own app.</p>
<pre style="white-space:pre-wrap"><code>RULES FOR THIS APP (last checked: [date])

ABOUT THIS APP
[Who uses it. What data it stores. Who should see what.]

HOW TO WORK
- Before you start, repeat back in one or two sentences what you understood I want. Wait for my OK.
- Before changing anything, explain in plain English what you will change and what it could break. Wait for my OK.
- Make one change at a time.
- If my request is unclear, ask me. Don't guess.

NEVER DO THESE WITHOUT ASKING ME FIRST
- Put an API key or secret in code that runs in the browser.
- Turn off row level security, or make any table readable by everyone.
- Delete data, or change payments, sign-in or who can see what.
- Add a new package or service.

NOT YOUR JOB (don't do these unless I ask)
- Redesign pages or change wording I didn't mention.
- "Tidy up" code that isn't part of this task.

WHEN YOU SAY SOMETHING IS DONE
- Tell me how you checked it works.
- Tell me what happens when a signed-out user, or a different user, tries the same thing.</code></pre>
<p>That's about 25 lines. Resist the urge to write 200.</p>
<h2>I'm not the only one thinking this way</h2>
<p><em>Added 4 December 2026.</em> When I started this series, "give the AI an engineer's rules" was my own theory, built from my own mistakes. So it was reassuring to come across people building AI agents who had arrived at the same thinking from a completely different starting point.</p>
<p>One example is <strong>Dr Eggbot</strong>, a community template for xAI's Grok Bot: a bot whose job is designing other bots. (<a href="https://mcp.so/grok-bot/dr-eggbot-v2" {_A}>the template</a>) Each bot it designs gets:</p>
<ul>
<li><strong>One clear job</strong>, and a written list of what it must <em>not</em> do.</li>
<li><strong>Only the tools it needs</strong> for that job, nothing extra.</li>
<li>For coding bots, a stricter standard that includes <strong>verified work</strong>: check it really works before calling it done.</li>
</ul>
<p>Different starting points, same conclusion: tell the AI what it's for, what to leave alone, and what "done" means. That doesn't prove rules always work, and as you'll see below, nothing can. But when people building AI agents and someone like me, learning from a pile of mistakes, end up in the same place, it's a good sign the idea is sound.</p>
<h2>What makes rules work, and what doesn't</h2>
<p><strong>Specific beats vague.</strong> "Be careful with security" changes nothing. "Never put a secret key in browser code" does. Anthropic's guide for Claude Code says the same: the more specific and concise your instructions, the more consistently they're followed. It also says to keep the file under 200 lines, because "longer files consume more context and reduce adherence." (<a href="https://code.claude.com/docs/en/memory" {_A}>Claude Code docs</a>)</p>
<p><strong>Short beats complete.</strong> Replit warns that extremely large files may not be fully processed. (<a href="https://docs.replit.com/features/project-setup/replit-dot-md.md" {_A}>Replit docs</a>) A rule the AI skims past is worse than no rule, because you think you're covered.</p>
<p><strong>Rules that fight each other lose.</strong> "Always make it work, whatever it takes" and "never change the database without asking" can't both win.</p>
<p><strong>Rules get old.</strong> Your builder changes every few weeks, and your app changes too. Once a month, read your rules from top to bottom: remove the ones you don't need any more, and add one for anything that went wrong since. Put the date at the top of the file, so you can see how old it is.</p>
<p><strong>Do rules cost more credits?</strong> A little, in theory. The AI reads your rules with every message, so a short rules file adds a small amount to what it reads each time. It's small next to what it already reads on every message: parts of your app's code and the conversation so far. In practice, good rules usually <em>save</em> credits: &ldquo;repeat back what you understood&rdquo; catches a misunderstanding before the AI rewrites five files, and &ldquo;one change at a time&rdquo; means fewer rounds of the AI fixing its own fixes. The one real extra is the &ldquo;explain first&rdquo; message before a change. For something tiny, like a typo, just say &ldquo;small change, no need to explain first&rdquo;. And keep the file short: a long rules file costs more and, as above, gets followed less.</p>
<h2>The part a rules file can't do</h2>
<p>This is the thing I didn't expect: <strong>the builders themselves tell you rules aren't guaranteed.</strong></p>
<ul>
<li>Lovable: in very long conversations, "instructions may not always be followed consistently." (<a href="https://docs.lovable.dev/features/knowledge" {_A}>Lovable docs</a>)</li>
<li>Replit, about its custom instructions: Agent is guided to follow them, "but strict requirements aren't guaranteed." (<a href="https://docs.replit.com/features/agent/agent-customization.md" {_A}>Replit docs</a>)</li>
<li>Claude Code, about CLAUDE.md: "They aren't enforced configuration." (<a href="https://code.claude.com/docs/en/memory" {_A}>Claude Code docs</a>)</li>
</ul>
<p>So a rules file is a request, not a lock. It makes good behaviour much more likely. It doesn't make bad behaviour impossible.</p>
<p>Engineers know this feeling. Their team has a rule too: "never put passwords in the code." They <em>still</em> run tools that check for passwords in the code before anything goes live. Not because they distrust each other, but because "we have a rule" and "we checked" are different things.</p>
<p>So for anything in your "never" list, don't rely on the rule alone. Check it with something that doesn't take the AI's word for it: a test, a scanner, or a second person.</p>
<h2>So, can one setting make an AI follow the engineer's path?</h2>
<p>Partly. A good rules file changes <em>how</em> the AI works: it explains first, goes one step at a time, and asks before touching the dangerous parts. That's most of the engineer's path, and it costs you twenty minutes.</p>
<p>What it can't do is <em>prove</em> the AI followed it. That needs a check from outside the builder.</p>
<h2>What's next</h2>
<p>Next in this series: <strong>the open database</strong>, the mistake that keeps showing up in AI-built apps, why it keeps happening, and what catches it.</p>
<p>Have a rule that saved you from a mistake? Tell me. The best ones will go in an update of this post.</p>
<p><em>Want to check whether your "never" list held? <a href="https://verilay.dev" style="color:#534AB7">Run a free check on verilay.dev</a>. It looks for keys in browser code, open database tables and missing sign-in checks, and explains each one in plain English.</em></p>
""",
    },
]
