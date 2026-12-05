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
