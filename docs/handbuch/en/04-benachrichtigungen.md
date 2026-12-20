---
title: Notifications
summary: Desktop notifications in the browser for everyone, plus channels (Teams, Slack, Discord, Telegram, Mattermost, ntfy, Gotify, Threema, Threema Broadcast, email, webhook), rules and the delivery log for admins.
audience: all
---

## Overview {#ueberblick}

Cobe News reports new stories in two ways:

| | Desktop notifications | Channels & rules |
|---|---|---|
| For whom | each person for themselves (readers and admins) | the team – set up by admins |
| Where to set it up | *Settings → Notifications* | *Settings → Channels & rules* |
| Where to | system notification of this browser | Teams, Slack, Discord, Telegram, Mattermost, ntfy, Gotify, Threema, Threema Broadcast, email or an own webhook |
| What | new security stories of the news feed | security stories, Vendor News and the state of the sources |

- **Desktop:** you choose severities, sources, topics and, if you like, systems and keywords – "only Palo Alto, only
  critical" works without an admin too. The browser shows new stories as system notifications – in the open tab and,
  if you like, also with the tab closed (Web Push).
- **Channels** say *where* a message goes. **Rules** say *what* goes to which channels. A rule can send to several
  channels, and several rules can use the same channel.

The two are independent: a rule changes nothing about your desktop notifications, and vice versa.

On top of that there are ways that concern only you:

| What | For whom | Where | More |
|---|---|---|---|
| Vendor news of your products – by e-mail, desktop push, Microsoft Teams or Threema, with quiet hours, absence and weekly review | members of a team, once an admin has allowed the ways | *Settings → Notifications*, tab *Vendor news of my products* | [Vendor news of my products](#meine-produkte) |
| Security stories of your own choice – by e-mail, Microsoft Teams or Threema | everybody, once an admin allows it | *Settings → Notifications*, tab *Security stories* | [Security stories just for you](#security-meldungen) |
| News about single CVEs (fix, KEV, EPSS, withdrawn) | everybody | star next to a CVE, sidebar *Watched CVEs* | [Watching CVEs](#cves-beobachten) |
| End of support as a calendar subscription | everybody (readers: the products from their team) | *Settings → Notifications*, tab *Calendar* | [Calendar (iCal)](#kalender-ical) |
| Send a story with a comment to your team | members of a team with a forward channel | "Forward to team" in a story and a finding | [Forward to my team](#weiterleiten) |

## Desktop notifications {#desktop}

The settings apply to your account. The state (permission, push) applies to the browser you are using right now.

### Switching them on {#desktop-einschalten}

1. Open Cobe News at its https address, e.g. {{base_url}}.
2. Go to [*Settings → Notifications*](/settings/notifications).
3. Switch on "Desktop notifications". The browser asks for permission – allow it.
4. Choose the **severities** (critical and high by default), the **sources** and the **topics**. Empty means: all.
5. Click "Save".

**Topics** ([what they mean](/docs/news-quellen#themen)): one of the chosen ones is enough, together with severity and
source – "Actively exploited, Exploit published" with all severities reports every story with one of the two topics.
What counts is the topic a story has **when it arrives** (from title, teaser, source and the KEV catalogue). A topic
that is added only later – e.g. from the details from the source – triggers no desktop notification any more; for that
there are [rules](#regel-themen), which send such a story then. The open tab and push with the tab closed filter alike.

**What the notification shows**: under the title come the severity (with the CVSS when the story names one),
"exploited" when the vulnerability is attacked, the products it is about and the source – e.g. "Critical (CVSS 9.2) ·
exploited · PAN-OS, Prisma Cloud · BSI". A story without a severity of its own shows none. When several stories come at
once, the summary names the highest severity and the products.

**Systems, keywords and "Don't show if it contains"** – as in the [rules](#regel-systeme), just for you:

- **Systems**: vendors ("All products of Palo Alto Networks") or single products from the whole catalogue – or at the top
  [Our products (from Vendor News)](#regel-systeme): every followed product, also ones added later.
- **Keywords**: your own words as chips (Enter or comma), whole words in the title or teaser, case ignored, plain text
  (at most 30, 2–60 characters each).
- Systems **or** keywords – one is enough, together with severity, source and topic.
- **Don't show if it contains**: if such a word is in the title or teaser, no notification comes.
- The notification then says why it comes: "Critical · Match: PAN-OS · heise online".
- What the story has **when it arrives** counts – above all what its title and teaser name. A system that comes only
  later from the details from the source triggers no desktop notification any more (as a topic); a
  [rule](#regel-systeme) sends such a story then.
- The filtering is done on the server: the open tab and push with the tab closed only get what matches.

Below, the card "State in this browser" shows:

| Row | Meaning |
|---|---|
| Permission | "Granted", "Blocked" or "Not asked yet" (then with the button "Allow in the browser"). |
| Background tab | "Background tab: active" with the time of the last check – or why not (e.g. "Save first"). |
| Push with the tab closed | Switch for Web Push in this browser: "Active", "Off", "Not available" (with the reason) or "Delivery failing". |

If the browser blocked notifications, allow them in the browser's site settings (lock icon in the address bar).

### Open tab and push with the tab closed {#desktop-push}

**Open tab (always):** as long as Cobe News is open in a tab – also in the background, in a minimised window or behind
another app – one of the tabs asks for new stories about once a minute. Each story appears only once, also with several
tabs. A click opens it. If the browser freezes a tab, another one takes over; when you come back, it catches up at once.
Nothing is lost, nothing comes twice – also after a reload.

**Push with the tab closed (optional, per browser):** with the switch "Push with the tab closed" the server sends new
stories through the push service of the browser vendor (Google, Mozilla, Apple, Microsoft). They then arrive even when
no tab is open – as long as the browser is running.

- The content (title, severity, source, link) is encrypted end to end. The push service only sees its size.
- The switch only works once desktop notifications are switched on and saved and the browser does not block them.
- While push is active in this browser, the open tab shows no notifications of its own – there are no doubles.
- At most 10 browsers per person; an eleventh replaces the oldest.
- Signing out switches push off for this browser. A deactivated account gets nothing. A session that merely expired
  does not end push.

For both ways: up to three stories of a round come one by one, more as one summary ("N more new stories"). The ones on
their own are the critical and the actively exploited first, then the newest; the summary's highest severity counts all
the other stories of the round. "Critical" stays on screen until you dismiss it. Desktop notifications only show security stories of the news feed; Vendor News and
the state of the sources come through channels and rules – the Vendor News of your own products also through
[Vendor news of my products](#meine-produkte).

### Test notification {#desktop-test}

1. Click "Test notification" (only works once permission is granted).
2. Switch to another tab or app. The notification arrives after **5 seconds**.
3. Read the result on the card.

The test takes the same way as real stories: through Web Push when push is active in this browser, otherwise through the
tab. Afterwards the card says:

- "Test delivered" – the browser handed the notification to the system. If you still see nothing, the system settings
  are the cause (see below).
- "The browser refused to show it" – with the browser's reason.
- No answer after 20 seconds – with push, the server probably does not reach the push service (outbound access, proxy,
  firewall), or the browser is offline.

The system settings decide whether and how notifications appear:

- macOS: *System Settings → Notifications →* allow the browser, Focus or "Do Not Disturb" off.
- Windows: *Settings → System → Notifications →* switch the browser on, "Do not disturb" off.

### Prerequisites {#desktop-voraussetzungen}

- **HTTPS.** Notifications only work over https (or localhost).
- **A certificate your computer trusts** – only needed for push. If the browser shows a certificate warning, it refuses
  the service worker. Push is then "Not available"; the open tab still notifies. Fix: mark the certificate as trusted or
  use one of your own CA (see [HTTPS](/docs/betrieb#https)).
- **The server reaches the push services** (outbound https). An admin sets this up, see
  [Web Push](/docs/integrationen#web-push). If Web Push is switched off on the server (`WEB_PUSH=0`), that is shown as
  the reason.
- **The browser is running.** Chrome and Edge usually keep running in the background, Firefox has to be open. Safari
  supports Web Push from macOS 13.

### Tip for macOS: notifications on the main display {#desktop-macos}

macOS shows notifications only on the **main display**. If you work with several screens and see nothing, look at the
other screen – or make the screen you look at the main display:

1. Open *System Settings → Displays*.
2. Choose the screen you want.
3. At "Use as", choose "Main display".

## Vendor news of my products {#meine-produkte}

If you are in a [team](/docs/anmeldung#teams) and products are assigned to you, you can have their Vendor News sent to
you: by **e-mail**, as a **desktop push**, in **Microsoft Teams** or by **Threema**. The part is there only while Teams is
switched on and you are in a team – or [watch a CVE](#cves-beobachten).

### Switching it on {#meine-produkte-einschalten}

1. Go to [*Settings → Notifications*](/settings/notifications?tab=vendor), tab *Vendor news of my products*.
2. At the top are **My products** – an admin decides in the team which they are.
3. Switch on the ways you want:
   - **E-mail** goes to the address of your account (shown there). Without one the switch cannot be switched on.
   - **Desktop** uses your browsers with "Push with the tab closed" ([above](#desktop-push)). Switch that on there first.
   - **Microsoft Teams** needs your own Workflows webhook ([below](#meine-produkte-teams)).
   - **Threema** goes to your own Threema ID, which you link once with a code ([below](#meine-produkte-threema)).
4. Choose **what** comes: *Vulnerabilities*, *Versions & EOL* and/or *[Advisory changed](/docs/vendor-news#aenderungen)*,
   and from which **severity** vulnerabilities and advisory changes come. By default *Vulnerabilities* and
   *Versions & EOL* are on, *Advisory changed* is off, and every severity comes.
5. Click "Save".

"Switched off by the admin" at a way means an admin has not allowed it. Under each way that is on you see when
something was last delivered – or the last error and when it is tried again.

### Creating your own Teams webhook {#meine-produkte-teams}

Teams takes the messages through a **workflow** you create yourself. It posts into a chat.

1. In Teams open the **Workflows** app (in the bar on the left, otherwise "…" → *Workflows*).
2. Choose the template **"Send webhook alerts to a chat"** or **"Post to a chat when a webhook request is received"**.
3. Enter a name (e.g. "Cobe News"), confirm the connection with your account and click "Next".
4. Choose the chat the cards should appear in – for example the chat with the Workflows bot – and click "Add workflow".
5. Copy the URL shown.
6. In Cobe News: switch **Microsoft Teams** on, paste the URL into *Workflow URL*, "Save", then **"Send test"**. A test
   card appears in the chat.

> [!NOTE]
> Only Microsoft addresses are accepted: `*.logic.azure.com`, `*.powerplatform.com` and `*.webhook.office.com`, only
> over https (port 443) and only public targets. Cobe News refuses other addresses.

- The URL is a secret: whoever knows it can post into your chat. Cobe News stores it encrypted and afterwards shows only
  its host. To change it you paste a new URL; "Remove URL" deletes it.
- The workflow runs under your account. If it is disabled or you delete the workflow, nothing arrives any more – the
  part then shows the error.
- "Send test" works at most every 10 seconds.

### Linking your Threema ID {#meine-produkte-threema}

Threema is available as a way once an admin has set up the [Threema Gateway](#threema-gateway) and allowed the way
under [Settings → Teams](/docs/anmeldung#teams-persoenlich). Threema and Threema Work work the same – all you need is
your Threema ID.

1. Look up your Threema ID: in the Threema app under *My profile* (8 characters, e.g. `ABCD1234`).
2. In Cobe News, enter the ID at the **Threema** way and click "Send code". Cobe News sends you a Threema message with
   an eight-digit code.
3. Enter the code and click "Link". Afterwards it says "Linked: ABCD1234".
4. Switch on the **Threema** way and click "Save". "Test message" sends a sample.

- If the gateway runs in **end-to-end mode**, Cobe News encrypts every message itself for the key of your ID. Threema
  only sees that a message goes to you – not what it says. In **basic mode** Threema encrypts and can read the text
  there. The Threema way says which one applies.
- When linking, Cobe News remembers in end-to-end mode the **key** of your ID. If it changes (a new device without a
  backup, a new ID), nothing goes out any more: the link ends and the way shows the reason. Simply link again.
- The link counts for both – **Vendor news of my products** and **Security stories**. "Unlink" switches Threema off in
  both. Watched CVEs come through the same ways, so by Threema too.
- A Threema ID can be linked to one account only. There are at most five codes per hour and person (and three per hour
  to the same ID); a code is valid for 10 minutes and becomes invalid after five wrong attempts.
- If an admin changes the Gateway ID, all links end – you then link again. When the gateway changes from basic to
  end-to-end, the links made in basic mode end.
- **No code arrived?** If *Settings → Privacy → Block unknown* is on in the Threema app (with Threema Work possibly set
  by your company), the app silently drops the Gateway ID's messages – Threema still reports them to Cobe News as sent.
  Add the Gateway ID (`*` and 7 characters – shown at the Threema way while the code is on its way) as a contact in
  Threema (add a contact by Threema ID), then ask for a new code.

### What comes and when {#meine-produkte-was}

- **Only what is new.** You get what comes after a way was switched on and after the product was assigned. Older news
  and anything from the first check of a product do not come.
- **Only these systems.** Below the severity you can pick vendors or products among your products – then only their
  vendor news comes ("All products of Palo Alto Networks" also covers products assigned to you later). Empty means: all
  your products. As with a rule's systems for Vendor News, the event's product counts – it is in every message anyway.
  There are no keywords here; they apply to security stories ([desktop notifications](#desktop-einschalten)). "Our
  products" is not offered here – vendor news exist for followed products only, it would be the same as empty. Watched
  CVEs always come.
- **Filter.** What your filter (kind, severity, systems) left out once does not come later after the filter is changed
  either.
- **Muted.** What you [muted](#stummschalten) does not come – also not when the mute ends.
- **Collected.** Several stories of one round come together: one mail, one card, one push with "N new vendor news". At
  most 100 per round, the most severe first; the rest comes with the next round.
- **Large teams.** With very many recipients Cobe News spreads the sending over several rounds: at most 2000 messages
  and about 30 seconds per round. Whoever has waited longest comes first. The next round follows right away, and the
  other tasks (news, Vendor News, push) go on in between.
- **Exactly once.** Each story comes at most once per way – also after a restart. If the server says "not now" (e.g.
  greylisting) or no connection is made at all (e.g. the mail server cannot be reached, the proxy does not let it
  through), Cobe News tries again later with growing pauses, at most twelve times. If the mail server refuses your address
  for good, it does not. If the message went out and only the answer is missing, it may have arrived – then not either.
- A click in the message opens the story in [Vendor News](/docs/vendor-news).
- **End of support.** With *Versions & EOL* the [warnings](/docs/vendor-news#eol-vorwarnung) 90 and 30 days before the
  end of support of each version entered of your products come as well.

### Quiet hours and urgent messages {#ruhezeiten}

Under [*Vendor news of my products*](/settings/notifications?tab=vendor&part=quiet), tab **Quiet hours**, you choose
when normal messages should not disturb you. Everything is off by default – then everything comes at once, as before.

- **Quiet hours**: a time window, e.g. 18:00–08:00 (across midnight), and if you like **the whole weekend**. Meanwhile
  normal messages are collected. When the quiet hours end they come as **one** summary per way.
- **Time zone**: *Europe/Berlin* by default. The times apply in this zone – also across the change to and from summer
  time (08:00 stays 08:00 local time).
- **Urgent still comes at once.** You choose what is urgent; all four by default:
  - severity **critical**,
  - added to **[CISA KEV](term:kev)** or actively exploited,
  - an **own version is affected now** (an [advisory change](/docs/vendor-news#aenderungen) with an effect),
  - a **[watched CVE](#cves-beobachten)**.
- **Desktop push** comes only for urgent messages in the quiet hours.
- **Delivery per way**: *At once* (default) or **Collected at HH:MM**. Normal messages on that way then wait for the time
  and come together once a day. If the time does not exist on a day (change to summer time, e.g. 02:30), the collection
  comes right after the gap; if it exists twice, only the first time.

Here too: each message exactly once per way, and what waits does not count against the limits of a round.

### Absence and deputy {#abwesenheit}

When you are away, the vendor news of your products go to a **deputy** – on the deputy's own ways. Enter it under
[*Vendor news of my products*](/settings/notifications?tab=vendor&part=absence), tab **Absence** (like *Weekly review*,
this tab is there only when you are in a team):

1. **From** and **To** (whole days, the end included, in your time zone; one year at most). A start in the past counts
   from now on.
2. Choose the **deputy**. You can choose an active member of one of your teams that gives you products. The deputy gets
   only the products of teams they are a member of themselves; you keep getting the rest.
3. **Do not apply the deputy's filter** (on by default) decides whose filter – systems, severity, kinds – says what the
   deputy gets for you:
   - **On:** yours. The deputy gets exactly what you would have got, even where their own filter would leave it out.
   - **Off:** the deputy's. What it does not let through keeps coming to you.
4. Optionally **Also to me**. Otherwise you get none of it in that time.
5. "Save".

- **Exactly once.** Each message comes exactly once per recipient and way – also when the deputy gets the product
  anyway. What the deputy gets for a product of their own always follows their own filter; one of the two reasons is
  enough.
- **No chains.** If the deputy is away too, their account is switched off or no way reaches them (none switched on, no
  address, no browser …), nothing is passed on. The messages then come to you, and the tab shows a hint.
- **If it does not arrive after all** – the deputy leaves the team before their quiet hours end, say –, the message goes
  to you. What the deputy has got never comes to you a second time.
- **Muted:** what the deputy has [muted](#stummschalten) they do not get for you either – and you do not get it in that
  time. It stays in the Vendor News. Your own mutes do not count for the deputy.
- **Private.** [Watched CVEs](#cves-beobachten) never go to the deputy; they keep coming to you.
- **End.** When the absence ends, everything comes to you again. "End now" ends a running absence at once; what went to
  the deputy in that time does not come to you again afterwards. While an absence is running, a later one cannot be
  entered – end it first.
- The deputy sees in the same tab for whom they are standing in and whether their filter applies. An admin
  can also enter the absence in the [team](/docs/anmeldung#teams-abwesenheit).

### Weekly review {#wochenrueckblick}

If an admin switches on the weekly review for your team, you can switch it on for yourself under
[*Vendor news of my products*](/settings/notifications?tab=vendor&part=weekly), tab **Weekly review** (off by default).
It comes once a week by e-mail to the address of your account – from next week on – and sums up what happened to the
team's products since the previous review (at most 14 days, the first one 7). The mail says the period. So no day is
left out when the weekday changes or a review came late:

- new vulnerabilities by severity, the most severe listed,
- own versions affected now,
- [advisory changes](/docs/vendor-news#aenderungen) with an effect on your versions,
- [end of support](term:eol) in the next 90 days,
- new versions,
- each with a link to Cobe News.

It comes exactly once per team and week, also after a restart. After an outage at most the last missed week comes,
never several old ones. Without a mail server set up nothing is attempted.

## Security stories just for you {#security-meldungen}

Security stories of **your own choice** to your e-mail address, your own Teams webhook or your Threema ID – like a
[rule](#regel-systeme), just for you, without an admin. The tab *Security stories* under
[*Settings → Notifications*](/settings/notifications?tab=news) is there once an admin allows it
([Settings → Teams](/docs/anmeldung#teams-persoenlich), off by default) – for every person, also without a team.

1. Switch on **E-mail** (to the address of your account), **Microsoft Teams** and/or **Threema**. For Teams enter the
   address of your [Workflows webhook](#meine-produkte-teams) – the same as for vendor news of my products. For Threema
   you [link your Threema ID](#meine-produkte-threema) – the same link for both.
2. As for the [desktop notifications](#desktop-einschalten), choose **severities**, **sources**, **topics**, **systems**,
   **keywords** and **Don't show if it contains**. Empty means: all. "Only Palo Alto, only critical": severity
   *Critical*, system "All products of Palo Alto Networks".
3. Click "Save".

- **Like a rule**: systems or keywords – one is enough –, together with severity, source and topic; an exclusion word
  keeps the story away. The backlog of a source switched on later never comes, nor what a story gets only by a
  recompute.
- **Later too, as a rule**: when a story matches only later – it is rated higher, its details from the source name
  PAN-OS, it gets the topic "Actively exploited", a new title, a further source carries it fresh –, it comes then; at
  most a week after it arrived. What a story gets only by a recompute (after a catalogue update, say) does not bring it.
- **Newly exploited**: when CISA or ENISA newly lists a vulnerability as exploited, an older story about it that you
  have not got yet comes as well ([as with a rule](#nur-neues)).
- **Only what is new, each story once**: what arrives after a way is switched on – at most once per way, also after a
  restart. **When you widen your choice** (another severity, source, topic, system or word, an exclusion word less),
  what matched before and still waits (quiet hours, the 15 minutes) comes as usual; other older stories only through a
  change of their own after that – no flood of old stories.
- **No flood**: at most one message every 15 minutes per way. Up to three stories come on their own, more as one summary
  ("12 new security stories") with the ten most urgent (actively exploited or critical first).
- **Why**: with systems or keywords the message says "Match: PAN-OS".
- **Quiet hours and collecting time** of [vendor news of my products](#ruhezeiten) apply here too: in the quiet hours
  the message waits and comes collected afterwards; with "collected at HH:MM" what arrived up to then comes. There is no
  exception for urgent stories here – that is what the desktop notifications are for.
- **Absence**: while you are [away](#abwesenheit) (without "Also to me"), nothing comes and nothing waits for your
  return – the news list has everything. There is no deputy here.
- **Muted**: stories whose CVEs you all [muted](#stummschalten) do not come.
- **Errors**: if the mail server does not accept mail right now (e.g. greylisting), Teams or Threema answers with an error or no
  connection is made, Cobe News tries again later with a growing pause. If the mail server refuses your address for good or
  only the answer is missing (the message may have arrived), it does not. Below the way stands the last delivery or the
  last error.
- While an admin switches the way off or your account is deactivated, nothing comes – not later either. The tab stays
  as long as a way of yours is on: switching off and changing the choice always works, switching on again only once the
  admin allows it.
- **The Teams address** is one for both – security stories and vendor news of my products. Removing it in either
  switches Teams off in both.

## Watching CVEs {#cves-beobachten}

Follow a single CVE – independent of teams and followed products. Click the **star** next to a CVE: on a story card
(when it names exactly one CVE), in an opened story and its source details, at a finding in Vendor News or on a product
card of the overview. Or enter the CVE id at the top right of [*Watched CVEs*](/watch) in the sidebar. After the star,
“To the list” in the confirmation goes straight to the CVE in the list.

### All CVEs of a story {#cves-alle}

When a story names many CVEs (a GitLab patch release, say), the opened story shows twelve of them first; **“+ N more
CVEs”** expands the whole list (each with copy and star), **“fewer”** collapses it again. At a finding in Vendor News
it is six.

- **“Watch all (N)”** above the list of CVEs watches all CVEs of the story at once – N are those you do not watch yet.
  A finding in Vendor News with several CVEs has the same button.
- Once you watch all of them, the button says **“Unwatch all”**: it stops watching every CVE of the story (also those
  you watch from elsewhere) – with “Undo” in the confirmation. Undo watches them anew from that moment, each with its
  previous origin.
- **Not enough room:** if not all new ones fit into your list, Cobe News asks first: “Only K left – watch the first K?”
  For a story the ones with the highest [EPSS](term:epss) come first, for a finding its order counts. When the list is
  full, you only get the hint to remove some first.
- “To the list” in the confirmation opens the list grouped by origin, at this story.

**Origin:** every watched CVE remembers where you watch it from – a story (with its title of then), a finding
(product, advisory, title) or “added one by one” (entered on the page). Watching the same CVE later from somewhere else
keeps the **first origin** (and the start) – nothing changes. CVEs you watched before version 0.1.42 have no origin
and are listed under “Added one by one”.

### The watchlist {#cves-liste}

[*Watched CVEs*](/watch) is a watchlist with what Cobe News knows about each CVE right now:

- **Tiles** at the top: *Watched* (of at most 500), *Actively exploited* (in [KEV](term:kev)), *No fix* (a source knows
  the CVE but names no fixed version yet) and *New since your last visit*. A click on a tile filters.
- **Filters** *All · KEV · No fix · EPSS high · New* and **order** *Last change* (default), *Severity*, *EPSS* or *CVE
  number*. “EPSS high” means a percentile from 0.9 – the same threshold from which a notice comes. Filter and order are
  in the address; a bookmark keeps them.
- **Group by** (next to the order, also in the address): **Product** (default), **Origin** or *None*. Each group
  shows its title at the top, the number of CVEs (“3 of 21 CVEs” when a filter hides some) and, briefly, *KEV*, *No
  fix* and *New*. The arrow collapses and expands a group. Filter and order apply within the groups. **“Unwatch
  group”** stops watching every CVE of the group – also those a filter hides right now – and, as for a single CVE,
  “Undo” takes it back (each CVE again with its origin).
  - **Product:** the CVEs by the product they concern – no matter whether you added them by star, with “Watch all” or
    by hand. Watch five CVEs that all concern GitLab and they are listed under *GitLab*. How the product is determined
    is explained [below](#cves-produkt). Groups with KEV or something new come first, then by name; *No product
    assigned* last.
  - **Origin:** the CVEs by the story or finding you watch them from ([origin](#cves-alle)). A click on the title opens
    the story or the finding. The group watched last comes first, *Added one by one* last. Older links with
    `?groups=1` open this grouping.
- **Rows:** the CVE id (copyable) with its title, severity, KEV (since when; ransomware in the tooltip),
  [EPSS](term:epss) (the percentile as a bar) and the first fixed version (“+2”: two more). “Public exploit code” next to the
  CVE id: a collection lists an exploit ([Public exploit](/docs/vendor-news#oeffentlicher-exploit)); the links are in the
  opened row. A CVE no source knows yet says “No source knows it yet”.
- **Open a row** (click it or the arrow): the **history** since you started watching, newest first – a fixed version
  appeared (in which advisory), added to KEV, EPSS rose, exploit published, an advisory withdrawn; at the bottom since
  when you watch it.
  Below: *Stories (n)* (the story list searching for the CVE), *Open advisory* (the vendor's page, else CSAF or NVD) and
  *Stop watching*. “Undo” in the confirmation takes that back – the CVE is then watched anew from that moment.
- **New since your last visit:** Cobe News remembers when you last opened the list. Whatever happened to a CVE after
  that is marked “New”. The marks stay until you open the page the next time. On your very first visit nothing is new,
  and adding a CVE yourself is no news.
- **Notifications off:** while no personal way is on, a thin line at the top says the list is only a reminder list and
  – where possible – leads to *Switch on a way*.

### Groups by product {#cves-produkt}

Which product a CVE concerns is worked out anew each time the list opens, from what is stored at that moment – in this
order:

1. **Catalogue products** Vendor News has linked the CVE's advisories to. A followed product comes first (the group
   says “Followed”), then the one with the most advisories, then the name. The catalogue's name of today counts – also
   for a [merged or renamed product](/docs/vendor-news#zusammengelegte-produkte); a
   [product outside the catalogue](/docs/vendor-news#eigene-produkte) has the name it was given. The group's title
   opens the product in Vendor News.
2. Else the vendor and product the [CNA](term:cna) names as affected in the CVE record (from cvelistV5, else from the
   NVD's copy) – as given there, case does not matter; “GitLab / GitLab” becomes “GitLab”. The group says “per CNA”.
   When the name is exactly that of a catalogue product, it is that product.
3. Else the vendor and product of the NVD's [CPE](term:cpe), made readable (`a:gitlab:gitlab` is the catalogue product
   GitLab, otherwise e.g. “Microsoft Windows Server 2022”). The group says “per NVD CPE”.
4. Else **No product assigned** – no source names a product yet (a CVE nobody knows yet, for instance).

A CVE that concerns several products is listed under the first; “+ N more products” in its row names the others in a
tooltip. Nothing is stored: when Vendor News links an advisory only hours after you started watching, the CVE is in the
right group the next time the list opens. Without grouping or by origin the product is shown small next to the CVE id.

### When a notice comes {#cves-meldungen}

The question mark next to “Watch” sums it up briefly.

A notice comes when something important happens to the CVE:

| Event | When |
|---|---|
| Fix available | an advisory (vendor, NVD, cvelistV5, OSV, CSAF) names a new fixed version – also through a revision |
| CISA KEV | the CVE is added to the catalogue of actively exploited vulnerabilities |
| EPSS | the percentile reaches **0.9** (among the 10 % likeliest) or the score rises by **0.1** (10 percentage points) since the last notice; at most one notice a day |
| Withdrawn | an advisory about the CVE is withdrawn (e.g. NVD rejects the CVE) |
| Exploit published | a switched-on collection (Metasploit, Exploit-DB, nuclei) lists an exploit for the CVE for the first time ([Public exploit](/docs/vendor-news#oeffentlicher-exploit)); **once** per CVE |

“Exploit published” comes only for entries that appear after a collection was first loaded: what a collection brings
the first time (or after it was switched off or not needed) is shown in the list but not notified. A failed download
does not count: what is new afterwards is notified. Severity of the notice: the
CVE's, at least *high*.

EPSS has a small margin: once a percentile above 0.9 was reported, the next such notice comes only after it fell below
0.85 – swinging around 0.9 makes no series of notices. The rise by 0.1 counts from the last reported value (or the
lowest value since).

- **Ways.** The notices come on your [personal ways](#meine-produkte-einschalten) – e-mail, desktop, Teams, Threema – with the
  same rules: only what is new, exactly once, collected per round, bounded rounds. The filters *kind* and *severity*
  do not apply to watched CVEs – you chose the CVE yourself.
- **Without a team.** Anybody can watch. Whoever is in no team but watches a CVE still sees the tab *Vendor news of my
  products* and can switch on their ways there. An admin allows the ways themselves under *Settings → Teams*; while
  Teams is off there are no personal ways – the list is then a reminder list, and the page says so.
- **Only what is new.** What was true of the CVE when you started watching it (already in KEV, already patched) is not
  reported.
- **Limits.** At most 500 CVEs per person, valid CVE ids only (`CVE-YYYY-NNNN`). Everybody sees and changes their own
  list only. “Watch all” works at most 20 times in five minutes; Cobe News checks the origin itself (the story must be
  visible in the lists, the CVE must be one it names).
- **No extra queries.** Cobe News asks no service extra for watched CVEs. What the sources fetch anyway counts. A CVE
  Cobe News does not know yet stays in the list ("No source knows it yet") and counts as soon as a source brings it.
  EPSS exists only for CVEs of findings and of stories of the last 30 days.

## Mute {#stummschalten}

A product or a CVE is a nuisance right now (a patch is scheduled, a false alarm is settled)? Mute it **for a while**:
for **7 days**, **30 days** or **until a date** (at most a year).

**Where:** in the **⋯** menu of a story or a product tile, at the bottom of a story or product drawer, on a finding and
in the list of [watched CVEs](#cves-liste) (an opened row).

**Confirm instead of mute?** When a finding is settled for everybody (e.g. the affected feature is not in use),
[confirm](/docs/vendor-news#treffer-bestaetigen) it – that applies to everybody and lasts.

**What it does – only for you:**

- **No personal notifications** about it on your ways (e-mail, desktop push, your own Teams webhook, Threema): vendor news of a
  muted product, findings whose CVEs are all muted, and the notices of a muted **watched CVE** – watching it was your
  choice too, the newer one counts until it ends. What is left out meanwhile does not come later.
- **In your lists** pale or hidden ("Show muted") and **not in your numbers** in the sidebar. A story counts as muted
  when **all** of its CVEs are – a story about five CVEs stays when you mute one of them.
- **Actively exploited stays visible:** when a muted product lands in the KEV catalogue you get no notification (your
  choice), but the tile stays in the list with "KEV while muted".

**What it does not touch:** other people, a team's channels, the admins' rules, the
[weekly review](#wochenrueckblick) and [stand-ins](#abwesenheit) – whoever stands in for you decides about their own
mutes. The [desktop notifications for news](#desktop) keep following severity and source.

**My mutes** (*Settings → Notifications → Mutes*) lists all running ones with the time left; *Unmute* ends one at
once. Expired ones disappear by themselves.

## Calendar (iCal) {#kalender-ical}

The end of support of your versions entered as a calendar to subscribe to ([iCal](term:ical)): one all-day event per
version on the day support ends, with reminders **90** and **30 days** before. The event holds product, version,
release line, date and a link to Cobe News – no CVE details and no names (not a version's label either).

**What is in it:** as an admin every followed product. As a reader the products your team assigns to you (only while
Teams is switched on). This is checked again on every fetch: if a product is added or your role changes, the calendar
is right with the next fetch.

### Creating the address {#kalender-adresse}

1. Go to [*Settings → Notifications → Calendar*](/settings/notifications?tab=calendar).
2. Click "Create a calendar address". The address is shown **only now** – copy it.
3. "Create a new address" ends the old one at once; "Delete the address" ends it.

### Subscribing in Outlook {#kalender-outlook}

1. **Outlook on the web / new Outlook:** open the calendar → *Add calendar* → *Subscribe from web*.
   **Classic Outlook:** Calendar → *Add calendar* → *From Internet …*.
2. Paste the address, give it a name (e.g. "End of support") and click *Import* or *OK*.
3. Outlook then fetches the events itself, usually every few hours. Changed dates arrive with the next fetch.

Apple Calendar and other apps also open the address through the link "Open in the calendar app (webcal)".

> [!WARNING]
> The address is a secret like a password: whoever knows it sees the events – without signing in. Do not pass it on.
> If it got into the wrong hands, create a new one.

- Cobe News stores only a fingerprint of the address, not the address, and writes it into no log.
- If your account is switched off, the address ends for good – after a reactivation you create a new one.
- A calendar may fetch the address at most 30 times in 10 minutes; more is briefly refused.

## Forward to my team {#weiterleiten}

You send a story or a finding in Vendor News with a short comment to your team – for example “Concerns our firewalls,
please patch today”.

1. Open the story (News) or, in a product's drawer, the finding (Vendor News) and click **“Forward to team”**.
2. If you are in several teams, choose the team. Only teams for which an admin has set a forward channel are offered.
3. Optionally write a **comment** (at most 1000 characters), **Forward**.

The message goes to the **team's channel** (Teams, Slack, Discord, Telegram, Mattermost, ntfy, Gotify, Threema,
Threema Broadcast, email or webhook) and contains: who forwards it, the title, a link to Cobe News and – for a finding – the
[urgency](/docs/vendor-news#dringlichkeit) and your versions. For a story your versions are included when its details
concern a followed product. In the chat channels it is the same **card** as a notification
([What a message looks like](#nachrichten-format)): product (only when reliably known), source, category, for a
finding the urgency and your versions, your comment as a field of its own, **"Comment"**, and the short description.
The email stays as it is.

Good to know:

- **An admin decides where it goes** – in the team under [Settings → Teams](/docs/anmeldung#teams-weiterleiten). You
  never choose an address or a channel yourself. Without a channel the button is off; the tooltip says why.
- The comment is **text only**: links are defanged (`example[.]com`, `https[:]//…`) and not clickable, `@` mentions
  nobody, formatting is shown as characters.
- **Limits:** at most 10 forwards per hour and person; the same story to the same team only once in 10 minutes (from
  whoever). The message says when it works again.
- If sending fails, the reason is in the notice (e.g. “the channel rejected the message”) – an admin should then check
  the channel. You can try again right away.
- "The team's channel is sending right now": Cobe News is sending something else to the channel at this moment. It waits a
  few seconds by itself; if it takes longer, try again in a moment. Such a try does not count towards the limits.
- If a Threema channel reached only **some** of its recipients, the notice names who has the message and who misses it
  (by the recipient's label, otherwise a shortened Threema ID). Click "Forward" again within the next 10 minutes and it
  goes only to those who miss it.
- Cobe News does not store who forwarded what.
- If *Teams* is off or you are in no team, there is no button.

## Channels {#kanaele .admin}

A channel is a target: a mailbox, a chat (Teams, Slack, Discord, Telegram, Mattermost), a push service (ntfy, Gotify),
Threema or an own [webhook](term:webhook). You find the channels under
[*Settings → Channels & rules*](/settings/rules), tab "Channels".

| Channel | Target | Format |
|---|---|---|
| Email | recipients (one address per line, at most 20); server in the row "Mail server" | HTML and text |
| Microsoft Teams | workflow URL (or the URL of a classic "Incoming Webhook") | Adaptive Card |
| Slack | incoming webhook URL `https://hooks.slack.com/services/…` | Block Kit |
| Discord | webhook URL `https://discord.com/api/webhooks/…` (also `discordapp.com`) | embeds |
| Telegram | bot token and chat ID | text message |
| Mattermost | incoming webhook URL `https://…/hooks/…` | Markdown (defused), colour by severity |
| ntfy | server, topic, optional access token | plain text, priority by severity |
| Gotify | server and application token | plain text, priority by severity |
| Threema | up to 50 Threema IDs, each confirmed with a code; needs the [Threema Gateway](#threema-gateway) | text message, at most 3500 bytes |
| Threema Broadcast | distribution list or group of a Broadcast ID, API key (see [Threema Broadcast](#threema-broadcast)) | text message, at most 3500 bytes |
| Webhook | own URL, e.g. an n8n workflow | JSON, version 1 (see [Webhook](#webhook)) |

Text from the feeds is defused for each format: no `@everyone` in Discord, no `<!channel>` in Slack, no own links in
Teams, no `@channel` and no Markdown in Mattermost; links only `http(s)`.

### What a message looks like {#nachrichten-format}

In Teams, Slack, Discord, Mattermost and Telegram every story is a **card** with labelled fields; ntfy and Gotify get
the same content as compact text. The colour follows the severity. **Threema** (Gateway and Broadcast) gets the card as
text: the title in bold, below it the fields, the link to the article and the link into Cobe News.

| Field | Content |
|---|---|
| Title | the story's title, linking to the original article – without the tags the BSI (WID/CERT-Bund) puts in front ("[NEU]", "[UPDATE]", "[UNGEPATCHT]", "[kritisch]" … "[niedrig]"): severity and topic are shown anyway. Other brackets and everything inside the title stay; the [webhook](#webhook) gets the title unchanged |
| **Product** | only when reliably known: for Vendor News the product with your version and the fix ("PAN-OS 11.1.2 → 11.1.6-h3"); for stories a followed product the [details from the source](/docs/news-quellen#details-aus-der-quelle) concern (likewise with version and fix), else the details' first affected product ("GitLab < 19.5.1"). When nothing is reliably known, the field is left out – nothing is guessed. A followed product is named as the catalogue names it today – also after a rename, a split or a [merge](/docs/vendor-news#zusammengelegte-produkte). |
| **Source** | the source's name |
| **Category** | the story's [topics](/docs/news-quellen#themen) (at most three) and the severity, e.g. "Zero-day · Actively exploited · Critical"; without a topic the severity and the kind of source ("High · Authority") |
| **Short description** | the first one or two sentences of the summary, at most about 200 characters – cut at a sentence end, a too long first sentence at the last word end with "…" |
| Footer | date in local time with the zone (Europe/Berlin, e.g. "2026-11-02 09:00 CET") and "Open in Cobe News" |

Example (Telegram):

```text
New security story · Critical to SOC

Chrome zero-day: Google fixes actively exploited flaw
Product: Chrome < 142.0.7444.59
Source: BleepingComputer
Category: Zero-day · Actively exploited · Critical
Google released an emergency update for Chrome. CVE-2026-1234 is already exploited.
2026-11-02 09:00 CET · Open in Cobe News
```

When **more than 3** stories come at once (a [summary](#einmal-pro-kanal)), it becomes a **compact list**: one line per
story – "title · product · category", the title opens the story in Cobe News – and "… and N more in Cobe News". So
every message stays within the services' limits (Discord: one embed, Slack: at most 50 blocks, Telegram: below 4096
characters, Threema: at most 3500 bytes). The labels are in the rule's language. What the email looks like is described under
[What the email looks like](#mail-format). The "Test" button sends the newest story (with its product, when known) or an
example in exactly this format.

### What the email looks like {#mail-format}

An email comes as HTML with an equivalent text part (for programs that show text only). It loads nothing – no images,
no tracking pixels.

- **Subject.** One story: severity and title ("[Cobe News] High: Emerson Ovation: Multiple vulnerabilities"). Several:
  how many and what they are about, in the mail's order – per story the own product it concerns, else what the title
  names before the colon, else the shortened title; at most about 150 characters, the rest as "+N" ("[Cobe News] 5 new
  stories: Emerson Ovation, SolarWinds Dameware +3"). With a TLP:GREEN story among them, "[TLP:GREEN]" comes first.
- **Header.** The heading ("5 new security stories", for one story its title) and below it a line with what matters
  most: "Highest severity: High · 1 concerns your products · 1 actively exploited" – parts that are zero are left out.
- **Order.** First what is urgent – **actively exploited** or **critical** –, then what concerns **your products**,
  then by **severity**, then the **newest** first. A [summary](#einmal-pro-kanal) picks its ten in the same order – a
  low finding of an own product never pushes out an exploited or critical story.
- **Per story** (up to 5 stories): severity, source and time; "Concerns your products: …" – highlighted – when the
  [details from the source](/docs/news-quellen#details-aus-der-quelle) concern a product followed in Vendor News (as the
  filter "Concerns our products" on the News page) or a Vendor News finding does. When the rule is limited to teams,
  only those teams' products count (when several rules brought the story, everything one of them covers); the title (without the BSI tags, see
  above); a line with the **product** (when reliably known), the first three **CVEs** ("+N" for more) and the
  **topics** ("Actively exploited", "Zero-day", "Exploit published" …); the summary; "Open article" and "Open in Cobe
  News".
- **From 6 stories** a compact list: one line per story – severity, product, the title as a link into Cobe News –
  without summaries.
- **Button "Open Cobe News".** With one story it opens exactly that story. With several it opens the news list filtered
  to exactly the message's stories – also those under "… and N more" (chip "From the notification (N)", up to 50 stories;
  more: the whole list). A Vendor News story opens its product right where it matters: a vulnerability at the finding,
  a new version or an end of support at "Versions", a revised advisory at "Changes", a watched CVE in the list of
  watched CVEs – "Open in Cobe News" as well. Several stories of one product open the product (at the tab they share,
  if any), of several products Vendor News. The same goes for the button in Slack and Teams, the click on ntfy, Gotify and desktop push messages and the personal
  messages; a forwarded story opens itself.
- **Time.** Local time with the zone's abbreviation, so it is unambiguous: "2026-11-04 11:19 CET" (summer: CEST; in
  German "MEZ"/"MESZ") – likewise in the chat cards, push texts and forwards. Channels use Europe/Berlin; [personal messages](#meine-produkte) the person's time zone (from
  their [quiet hours](#ruhezeiten), else Europe/Berlin as well).
- **Light and dark.** The mail has a light and a dark colour scheme; programs with a dark mode (Apple Mail, iOS, Outlook
  for Mac and Outlook.com, Thunderbird) show the dark one, the severity stays readable in both.
- **Footer.** Why the mail comes: "Rule “Critical” · Edit rule" – the link opens the rule under *Settings → Channels &
  rules* (with several rules the list; admins only). Personal messages say instead for which products and CVEs they come
  and where to switch them off.

### Creating a channel {#kanal-anlegen}

1. *Settings → Channels & rules*, tab "Channels".
2. Click "Add channel" and choose the kind.
3. In the drawer, give it a **name** (at least 2 characters, e.g. "Teams SOC"). The box "How to set it up" sums up the
   steps.
4. Enter the target (URL, token or recipients – see below).
5. Save.
6. In the list, click "Test" at the channel.
7. On the tab "Rules", decide what goes to the channel (see [Rules](#regeln)).

For each channel the list shows the target (only the host, the recipients or the chat ID), which rules use it ("used by
no rule" if none) and its state: "Last sent …", "Nothing sent yet" or the last error. The kind of a channel cannot be
changed – for another service, create a new channel.

### Microsoft Teams (Workflows) {#teams}

Teams takes messages through a **workflow**. Its template is called "Post to a channel when a webhook request is
received".

1. In Teams, click "…" (More options) at the channel you want and choose "Workflows".
2. Choose the template "Post to a channel when a webhook request is received".
3. Give it a name (e.g. "Cobe News"), confirm the connection with your account and click "Next".
4. Check team and channel and click "Add workflow".
5. Copy the URL shown. It lives on `*.logic.azure.com` or `*.powerplatform.com`.
6. In Cobe News, create a channel "Microsoft Teams", paste the URL into "Workflow URL", save and test.

> [!NOTE]
> The workflow runs under the account that created it. If that account is deactivated, no more messages arrive. Create
> it with an account that stays, and write down who owns it.

The URL of a classic "Incoming Webhook" (`*.webhook.office.com`) works as well. Microsoft is retiring these connectors
step by step, though – use Workflows for new channels. If the URL lives on another host (e.g. an own cloud environment),
an admin has to add it to `WEBHOOK_HOSTS` (see [Allowed targets](#webhook-ziele)).

### Slack {#slack}

Slack takes messages through an **incoming webhook**: a Slack app that posts whatever goes to its URL into a fixed
channel.

1. On [api.slack.com/apps](https://api.slack.com/apps), choose "Create New App" → "From scratch", enter a name and the
   workspace.
2. In the app, open "Incoming Webhooks" and switch it on.
3. Click "Add New Webhook to Workspace", choose the Slack channel and allow it.
4. Copy the URL `https://hooks.slack.com/services/…`.
5. In Cobe News, create a channel "Slack", paste the URL into "Webhook URL", save and test.

If your workspace already has the app "Incoming Webhooks" from the Slack directory, its URL works too.

### Discord {#discord}

1. In Discord, open *Server Settings → Integrations → Webhooks* (you need the permission to manage webhooks).
2. Click "New Webhook", choose a name and the channel.
3. Click "Copy Webhook URL".
4. In Cobe News, create a channel "Discord", paste the URL into "Webhook URL", save and test.

Cobe News only takes URLs on `discord.com` or `discordapp.com` with the path `/api/webhooks/…`. Messages trigger no
mentions.

### Telegram {#telegram}

Telegram needs a **bot** and the **chat ID** of the chat it writes to.

1. In Telegram, open the bot @BotFather, send `/newbot`, give it a name and a username (ending in `bot`).
2. Copy the token (form `123456789:AA…`). Whoever has it can write in the bot's name.
3. Add the bot to the group – to a channel as an admin with the right to post.
4. Write a message in the chat, e.g. `/start`.
5. In your own browser, open `https://api.telegram.org/bot<TOKEN>/getUpdates` (replace `<TOKEN>`) and read the value
   `chat.id`.
6. In Cobe News, create a channel "Telegram", enter "Bot token" and "Chat ID", save and test.

Chat IDs: groups start with `-`, channels and supergroups with `-100`, public channels also work as `@name`.

### Email {#e-mail}

Emails go out through an [SMTP](term:smtp) server that applies to all email channels. It is in the row **"Mail
server"** above the list of channels: server and port, plus "set up" or "not set up".

1. In the row "Mail server", click "Configure" or "Edit".
2. Enter:
   - "Server" and "Port",
   - "Encryption": [STARTTLS](term:starttls) (usually port 587), SSL/TLS (port 465) or "None (internal relay
     only)",
   - "Verify certificate" – leave it on,
   - "User" and "Password" – empty for a relay without sign-in,
   - "Sender address" (required) and "Sender name".
3. Enter an address at "Test mail to" and click "Send test mail". The test takes the values in the form, also unsaved.
4. Save.
5. "Add channel" → "Email", enter the recipients (one address per line, at most 20), save and test.

Good to know:

- A new email channel without a configured server asks for the server first. Channels without a server show "Mail
  server missing".
- Saving the server restarts all email channels – without a pause and without the old error.
- If server, port, encryption, "Verify certificate" or user change, you have to enter the password again.
- A relay in the company network is fine. Cobe News' own Docker networks and the Docker host (the container's
  gateway, `host.docker.internal`) work only when their address is in `SMTP_ALLOW_INTERNAL` (see
  [Operations](/docs/betrieb#env-referenz)) – then also by name. Loopback (`127.0.0.1`), link-local including cloud
  metadata, "any" and multicast are always blocked, even with an entry. A relay that listens only on the server's
  `127.0.0.1` is reached through the Docker host's address, not through `127.0.0.1`.
- Errors only show their kind (refused, no connection, TLS …), never the server's text.
- If the server does not accept **single recipients** (say an address that no longer exists), the mail goes out to the
  others and is not repeated. Who did not get it is shown with the server's answer on the channel and in the
  [delivery log](#zustellprotokoll) – also for a test. Remove the address or have it corrected. If it says **temporary**
  (code 4xx, e.g. greylisting), the address is fine: the recipient misses this one mail, the next one normally arrives.
- If the server does not accept the whole mail **for now** (code 4xx), Cobe News tries again with a growing pause, as after
  any error.

### Mattermost {#mattermost}

Mattermost takes messages through an **incoming webhook** – like Slack, but on your own server.

1. In Mattermost open *Main menu → Integrations → Incoming Webhooks* (a system admin must have allowed integrations).
2. Click "Add Incoming Webhook", choose a title and the channel, save.
3. Copy the URL `https://chat.corp.example/hooks/…`. Whoever knows it can post to the channel.
4. In Cobe News create a channel "Mattermost", paste the URL into "Webhook URL", save and test.

Each story comes as an attachment with a colour bar by severity (critical red, high orange …), with the title as a
link, the fields product, source and category, the short description, date and a link to Cobe News
([What a message looks like](#nachrichten-format)). Text from the feeds is defused: Markdown characters are escaped
(no own links, emphasis or emoji), `@channel`, `@all`, `@here` and `@name` mention nobody, `~channel` becomes no channel
link. Only `https://`. The server is usually internal – its address must then be in `WEBHOOK_PRIVATE_NETS` (see
[Allowed targets](#webhook-ziele)).

### ntfy {#ntfy}

ntfy is a simple push service: whatever goes to a **topic** shows up on every phone and browser
subscribed to it – through the ntfy app, without an account. You can use the public server ntfy.sh or run your own.

1. Make up a topic. On a public server anyone who knows the name can read and write – pick a long, random name
   (letters, digits, `-` and `_`, at most 64 characters).
2. Protected topic (recommended, on your own server with access control): create a user allowed to write to the topic
   and an **access token** for it (`ntfy token add <user>` – it starts with `tk_`).
3. In Cobe News create a channel "ntfy":
   - **Server**, e.g. `https://ntfy.corp.example` (also with a path behind a reverse proxy, without `?` and `#`),
   - **Topic**,
   - for a protected topic switch on "Access token" and enter the token,
   - optionally **tags** (comma-separated, at most 5) – a tag naming an emoji (`warning`) is shown by ntfy as that
     emoji in front of the title.
4. Save and test. Subscribe to the topic on the same server in the ntfy app.

| Severity | Priority | Tag (emoji) |
|---|---|---|
| Critical | 5 (urgent) | `rotating_light` |
| High | 4 | `warning` |
| Medium | 3 | `large_orange_diamond` |
| Low | 2 | `small_blue_diamond` |
| Info | 1 | `information_source` |

A tap on the notification opens the story in Cobe News (for a summary exactly its stories as a filtered list). Cobe
News sends everything as JSON in the body to the server's root – title and text are never in a header; they are plain
text (ntfy's Markdown stays off), line breaks and control characters are removed. The token goes only in the header
`Authorization: Bearer …`.

### Gotify {#gotify}

Gotify is a self-hosted push server with its own Android app and web UI.

1. In Gotify, under *Apps*, click "Create Application", give it a name (e.g. "Cobe News"), save.
2. Copy the application's **token**.
3. In Cobe News create a channel "Gotify": enter **server** (e.g. `https://gotify.corp.example`, also with a path) and
   **application token**, save and test.

Priority by severity: critical 10, high 8, medium 5, low 2, info 1 – the app lets you choose from which priority on it
rings. The text is plain text (`text/plain`), a tap opens the story in Cobe News. The token goes only in the header
`X-Gotify-Key`, never in the URL.

> [!NOTE]
> Mattermost, ntfy and Gotify work only over `https://` and through the same egress check as all webhooks: public
> addresses; internal ones, the own Docker networks and the Docker host only through `WEBHOOK_PRIVATE_NETS`; never
> loopback or link-local. They are not available as **personal ways** (vendor news of my products) yet – only as channels for
> rules and team forwards.

### Threema Gateway {#threema-gateway}

All Threema messages – "Threema" channels, confirmation codes and the personal way – go out from **one Gateway ID** of
your organisation. The gateway is off by default; every message costs credits (bought from Threema).

Threema sets up a Gateway ID for one of two modes. **Mode of the Gateway ID** in Cobe News has to be the same one, else
Threema refuses every message:

| Mode | What you need | Who can read the text |
|---|---|---|
| **End-to-end** (recommended) | Gateway ID, API secret and private key | only Cobe News and the recipients: Cobe News encrypts every message itself (NaCl) |
| **Basic** | Gateway ID and API secret | Threema as well: the message goes to Threema over TLS and is encrypted only there |

If you already send with a script of your own through `send_simple`, your ID is in basic mode.

**Setting up basic mode**

1. Under [*Settings → Channels & rules*](/settings/rules), click "Configure" in the **Threema Gateway** line and pick
   the mode "Basic".
2. Enter the **Gateway ID** (`*XXXXXXX`) and the **API secret** and save.
3. "Check" with your own Threema ID in the field "Test message to". Without an ID, Cobe News checks only the credentials
   and the credits; only the test message shows whether the ID may send in basic mode.
4. **Switch on** and save.

**Setting up end-to-end mode**

1. Under [*Settings → Channels & rules*](/settings/rules), click "Configure" in the **Threema Gateway** line.
2. "Generate key pair": Cobe News generates the key pair and shows the **public key**. It shows the **private key**
   exactly **once** in a dialog – copy it and keep it safe (e.g. in a password manager); it is never shown again. It is
   stored encrypted. If you already have a key pair (e.g. from Threema's gateway tools), enter the private key instead
   (64 hex characters or `private:…`).
3. Request a Gateway ID in end-to-end mode at gateway.threema.ch and give the public key there. Threema keeps this key
   for the ID **for good**.
4. Enter the **Gateway ID** (`*XXXXXXX`) and the **API secret** and save.
5. "Check": Cobe News asks for the credits and compares the key with the one Threema has for the ID. With your own
   Threema ID in the field "Test message to" a test message comes as well. There are three answers about the key:
   - **It matches.** All fine.
   - **It does not belong to this Gateway ID.** Another one is registered at Threema; nobody could read the messages. So
     Cobe News sends nothing (the line shows "held – the key does not match"), no test message either, until the right
     private key is entered and checked.
   - **Cannot be checked.** Threema names no key for the Gateway ID. That holds nothing back. Send yourself a test
     message: if you can read it in Threema, the key matches.
6. **Switch on** and save.

- **Credits**: Cobe News asks for them on "Check" and then every six hours (only while the gateway is on). Below
  "Warn below" (500 by default) the line shows a warning, and the server log reports it. If Threema refuses a message
  for lack of credits, it shows 0, the channel shows "No Threema credits left" and tries again later; Cobe News then asks
  for the credits every 15 minutes.
- **Back up the private key**: Threema does not take a new key for an existing Gateway ID. If the private key is lost
  (database and backup gone), the Gateway ID is unusable – you need a new one. So keep the copy from step 2 (or the key
  you entered) separately; Cobe News' [backup](/docs/sicherung) holds it only encrypted with the master key.
- **Replacing the key** only makes sense while the Gateway ID has not been requested yet (or for a new Gateway ID). Once
  "Check" has confirmed the key of the switched-on gateway at Threema, Cobe News refuses to replace it – switch the
  gateway off first. After a replacement Cobe News sends nothing until you run "Check" (the line shows "held – run
  "Check"") – and still nothing if the key does not match.
- **Secrets not readable** (e.g. after a restore with another `SECRET_KEY`): the line shows "held – secrets not
  readable". Enter the API secret and the **same** private key as before again – this works with the gateway switched on.
- **Gateway off or held** is a pause for the personal messages: what waited already (in quiet hours, say) is sent
  afterwards; what came up during the pause is not sent on this way later. What waits expires after a week.
- **Changing the Gateway ID**: that is a new sender. All recipients of the Threema channels are paused and have to be
  confirmed again, all personal links end. The API secret has to be entered again.
- **Changing the mode** (same Gateway ID): from end-to-end to basic everybody stays confirmed and the private key stays
  stored. From basic to end-to-end, whoever was confirmed in basic mode is paused and their personal links end – their
  key has not been confirmed yet, a new code does that. Back in basic mode, these recipients count as confirmed again
  without a new code; people link their ID anew.
- **Proxy**: if `HTTPS_PROXY` is set on the server, the requests go through it by default ("Through the proxy"). The
  proxy has to allow `msgapi.threema.ch` (gateway) and `broadcast.threema.ch` (only for Threema Broadcast), port 443
  each. If it refuses, nothing went out: Cobe News shows it as an error and tries again later.
- Connections go only to `https://msgapi.threema.ch` (TLS verified, public addresses only, timeouts) – never to a
  configurable address. Cobe News needs no callback and is not reachable from outside; so there are no read receipts.

### Threema {#threema}

A "Threema" channel sends to a list of **confirmed Threema IDs** (at most 50) – Threema and Threema Work. It needs the
set-up and switched-on [Threema Gateway](#threema-gateway).

1. Create a "Threema" channel, give it a name, save.
2. Under **Recipients** enter the Threema ID (e.g. `ABCD1234`, optionally a label) and click "Add".
   For many at once: "Paste several" ([below](#threema-liste)).
3. "Send code": the person gets a Threema message with a six-digit code and tells it to you.
4. Enter the code and click "Confirm". Only then does the ID get stories.

If no code arrives, the person's app probably blocks unknown senders (*Settings → Privacy → Block unknown*, with Threema
Work possibly set by the company): they add the Gateway ID as a contact in Threema (add a contact by Threema ID), then
send a new code. Threema reports such messages as sent – Cobe News cannot see it.

- When confirming, Cobe News remembers the **key** of the ID in end-to-end mode. If it changes, nothing goes to that
  ID any more: it is **paused** ("paused – key changed") until it is confirmed with a new code. The other recipients
  still get the story. Cobe News asks for the current key at most hourly when sending – a change is noticed within the
  hour.
- A code is valid for 10 minutes; at most one per minute and recipient and 20 per hour and channel; after five wrong
  attempts it becomes invalid.
- **Format**: plain text, Threema's own bold only for the headings. Nothing from feeds can trigger Threema formatting
  (`*`, `_`, `~`) or a mention (`@[…]`). At most 3500 bytes per message, a digest for many stories.
- If delivery certainly fails for single recipients (e.g. throttled, no connection), Cobe News retries later only for
  them. It remembers **every story** per recipient, also those of a digest: whoever has it does not get it again on its
  own.
- If Threema keeps refusing messages to **one** recipient while the others get them (at least five attempts over at
  least an hour), it is **paused** ("paused – delivery fails", with the last error) and no longer holds up the channel.
  "Resume" takes it back without a new code; stories of the pause are not sent later.
- If the answer is missing or unreadable after sending (a timeout, a broken connection), the message may have arrived:
  Cobe News counts it as sent and does not send it again (the server log notes it) – rather a lost message than a
  duplicate.

### Pasting several recipients {#threema-liste}

One ID per line, with a label behind it if you like. The list out of a script works too, with the name as a comment:

```
ABCD1234 Anna
EFGH5678; On-call
# Ben
"IJKL9012",
```

Before adding them, Cobe News shows which recipients it found and names lines in which no ID is clear.
IDs that are commented out (`# ABCD1234`) are left out. IDs already on the list stay as they are. Here too every person confirms their ID with a code of their own – so a typo sends no stories to
strangers.

### Threema Broadcast {#threema-broadcast}

With **Threema Broadcast** (part of Threema Work) a "Threema Broadcast" channel sends to a **distribution list** or a
**group** of a broadcast ID. Who is in it you manage in Threema Broadcast – Cobe News needs no gateway for it.

1. In Threema Broadcast, create an **API key** under *Settings → Your profile → API Keys*.
2. In Cobe News create a "Threema Broadcast" channel, enter the key and click "Load".
3. Pick the **broadcast ID** and the **distribution list or group** from the lists, save and test.

- The API key is a secret: stored encrypted, never returned, sent only to `https://broadcast.threema.ch`. "Load" only
  reads, nothing is sent.
- Threema's documentation allows 10 000 requests per day. Cobe News makes at most 9000 for all broadcast channels
  together and continues the next day after that. If Threema throttles (HTTP 429), Cobe News waits as long as asked.
- If the answer is missing or unreadable after sending, the message counts as sent – never twice to the whole list or
  group.

### Testing, errors and pause {#kanal-testen}

"Test" sends a test message right away with the newest story (or an example story). It is marked as a test and does not
count as sent. The **saved** channel is tested – so save first. Two tests of the same channel are at least 3 seconds
apart. "The channel is sending right now" means: something else is going out to the channel at this moment – test again in
a moment.

If sending fails, the story stays open for that channel. Cobe News tries again with a growing pause: 2, 4, 8 … minutes
up to 6 hours at most. If the service asks for a wait (HTTP 429, or 503 with `Retry-After`), Cobe News waits at least
that long. A broken channel never holds back the others. When a test arrives, error and pause disappear; whatever
waits for the retry goes out in the next round. Changing the target also resets error and pause.

**Only one message is refused** (HTTP 400, 413, 422 or a content filter of the mail server) while the channel works
otherwise: the channel goes on, new stories come without a pause. Cobe News tries the refused message on its own up to
5 times (after 2, 4, 8 … minutes, at most 30). A summary is halved meanwhile until only the story it is about is left
– the others arrive. After that Cobe News gives up; it can be sent again by hand in the delivery log. Until then the
channel shows "Single messages did not arrive, the channel goes on". The same applies when only some recipients of a
Threema channel were not reached.

**If nothing else arrived yet**, it can be the message or the channel (say a chat that no longer exists). The channel then
shows the error and pauses for 30 minutes at most. New stories do not wait for the end of this pause: Cobe News tries them
every two minutes, three messages at a time at most. From the second refusal on it halves a summary. As soon as something
arrives, the channel goes on. A message is given up only if the channel accepted something since its first attempt – a
channel that refuses everything loses no story. After a clear error of the channel (sign-in, deleted URL, no connection),
however, everything waits for the next try.

| Error | What to do |
|---|---|
| Target not allowed | The address is internal. See [Allowed targets](#webhook-ziele). |
| This host is not allowed | Teams/Slack: host in `WEBHOOK_HOSTS`; Discord: only `discord.com`. |
| Sign-in refused | HTTP 401/403 or SMTP sign-in: check token, password or auth header. |
| Refused by the recipient | HTTP 404/410 (URL deleted, e.g. workflow removed) or recipients refused: check the URL or addresses. |
| The mail server does not accept the mail right now (temporary) | SMTP code 4xx, e.g. greylisting or a full queue: nothing to do, Cobe News tries again. If it stays, check the mail server. |
| Throttled by the service | too many messages; Cobe News waits and tries again. |
| No answer | timeout: check network, proxy and firewall. |
| TLS error | check the target's certificate; an own CA comes through `CA_FILE`. |
| Stored secret unreadable | The key changed: enter URL, token or secret again. |
| The proxy does not let the connection through | Allow the target in the proxy (Threema: `msgapi.threema.ch`, `broadcast.threema.ch`) or check the proxy sign-in. Nothing was sent. |
| The channel's rules could not be evaluated | The database did not answer in time; Cobe News tries again by itself. If it stays, look into the log. Other channels are not affected. |
| No Threema credits left | Buy credits for the Threema Gateway; Cobe News tries again later. |
| No confirmed recipient | Confirm at least one ID with a code in the Threema channel. |
| Threema refused to send | HTTP 400: does the mode (end-to-end or basic) fit the Gateway ID? In basic mode the Threema ID may be wrong as well. The recipients stay confirmed; if only **one** keeps being refused while the others get the stories, it is paused. |

Every attempt – also every test – is in the [delivery log](#zustellprotokoll), with the HTTP status or SMTP code.

### Secrets {#geheimnisse}

Webhook URLs (also Mattermost's), the Telegram bot token, topic and token of ntfy, the Gotify token, the HMAC secret,
the auth header value, the SMTP password, API secret and private key of the Threema Gateway and the Threema Broadcast
API key are stored encrypted ([master key](term:masterkey) `SECRET_KEY` or the file
`data/secret.key`). The browser never gets them back – it only sees "stored" and the host. An empty field on saving
keeps the old value. Topic and token of ntfy and the Gotify token belong to their server: whoever changes the server has
to enter them again – they never go to a new target unasked. The server address itself is no secret and is shown.

## Generic webhook {#webhook .admin}

The channel "Webhook" sends every notification by `POST` as JSON to an own URL – e.g. to n8n, Node-RED or an own
service. Optionally with an [HMAC](term:hmac) signature and an own auth header. In the drawer, "Show example" shows the
format.

### Content (JSON, version 1) {#webhook-payload}

This is what a message looks like (formatted for reading here – the real body is compact JSON in UTF-8, without spaces
and with non-ASCII characters as they are):

```json
{
  "version": 1,
  "type": "news.stories",
  "id": "00000000-0000-4000-8000-000000000001",
  "sent_at": "2026-10-28T12:00:03Z",
  "app": "cobe-news",
  "app_url": "https://news.corp.example:8095/",
  "channel": "n8n SOC",
  "rules": ["Critical to SOC"],
  "lang": "en",
  "total": 1,
  "more": 0,
  "stories": [
    {
      "id": "00000000-0000-4000-8000-000000000002",
      "title": "Critical flaw in Example Gateway (CVE-2026-0001)",
      "summary": "Attackers can run code without signing in …",
      "url": "https://news.example.com/advisory/2026-0001",
      "link": "https://news.corp.example:8095/?story=00000000-0000-4000-8000-000000000002",
      "severity": "critical",
      "source": "Example Feed",
      "published_at": "2026-10-28T11:58:00Z",
      "cves": ["CVE-2026-0001"],
      "kind": "news",
      "topics": ["exploited"],
      "product": "Example Gateway < 2.4.1"
    }
  ]
}
```

| Field | Meaning |
|---|---|
| `version` | Format version, currently `1`. New fields may be added; an incompatible change raises the version. |
| `type` | `news.stories`, `news.forward` ([forward to the team](#weiterleiten)) or `news.test` (button "Test"). |
| `id` | ID of the message, equal to the header `X-Cobe-Delivery`. The same message sent again has the same `id`; a test gets a new one every time. |
| `sent_at` | Time it was sent (UTC). |
| `app_url` | Address of this installation (`BASE_URL`). |
| `channel`, `rules` | Name of the channel and of the rules that brought the stories (empty for a test). |
| `lang` | Language of the rule: `de` or `en`. |
| `total`, `more` | Stories in total; `stories` holds at most 10, `more` counts the rest. |

Fields of a story in `stories`:

| Field | Meaning |
|---|---|
| `id` | ID of the story or event. |
| `title`, `summary` | Title and summary. |
| `url` | Original link (empty if it does not start with `http(s)`). |
| `link` | opens the story in Cobe News. |
| `severity` | `critical`, `high`, `medium`, `low` or `info`. |
| `source` | Name of the source. |
| `published_at` | Publication (for Vendor News and source events: time of the event). |
| `cves` | CVE numbers, if known. |
| `kind` | `news`, `vendor.vuln`, `vendor.version`, `vendor.eol`, `vendor.change` or `source.health`. |
| `topics` | the story's [topics](/docs/news-quellen#themen): `zeroday`, `exploited`, `poc` (exploit published), `ransomware`, `nopatch`, `breach`, `supply`, `phishing`, `ot` (since 0.1.46; for Vendor News `exploited` when actively exploited). |
| `product` | the product when reliably known (like the field "Product" of the [cards](#nachrichten-format)), else empty (since 0.1.46). |
| `match` | why the rule brings the story: the names of its systems and keywords that matched (e.g. `["PAN-OS"]`), else empty (since 0.1.53). |

For `vendor.*`, `link` opens the product on the Vendor News page; `source` is "Vendor News". For `source.health`, `url`
and `link` lead to the page *Integrations → Health*; the severity is `high` (dead), `medium` (disturbed) or `info` (back
to normal).

> [!WARNING]
> Titles, summaries and links come from third-party feeds. Treat them as untrusted at the receiver – do not run them as
> commands, do not show them unchecked as HTML.

### Forwarded stories {#webhook-weiterleiten}

If a webhook channel is a [team's forward channel](/docs/anmeldung#teams-weiterleiten), a forwarded story arrives with
`"type": "news.forward"` (header `X-Cobe-Event: news.forward`, signed as usual). Instead of `stories` it carries an
object `forward`: `by` (display name), `team`, `comment` (defanged, line breaks kept), `kind` (`story` or `finding`),
`title`, `summary`, `url`, `link`, `severity`, `source`, `published_at`, `cves`, `score` (`value`, `level` – findings
only), `versions` and, since 0.1.46, as in `stories`, `topics` and `product` (empty when not reliably known). Treat name and comment as untrusted at the receiver as well.

### Headers and response {#webhook-header}

| Header | Content |
|---|---|
| `Content-Type` | `application/json` |
| `User-Agent` | `Cobe-News-Webhook/1` |
| `X-Cobe-Event` | like `type`: `news.stories`, `news.forward` or `news.test` |
| `X-Cobe-Delivery` | like `id` |
| `X-Cobe-Timestamp` | Unix time in seconds – only with a signature |
| `X-Cobe-Signature` | `sha256=` and the HMAC as hex – only with a signature |
| own header | e.g. `Authorization` – only with "Own auth header" |

The receiver's response:

- **2xx** means delivered.
- Cobe News does not follow redirects (3xx) – they count as an error.
- 401/403 shows "Sign-in refused", 404/410 "Refused by the recipient", 429 "Throttled by the service", anything else
  "The other side refused the call". A `Retry-After` (seconds or a date) is respected with 429 and 503.
- 400, 413 and 422 count as a refusal of **this one** message: the channel goes on with the next ones (see
  [Testing, errors and pause](#kanal-testen)).
- The receiver has 10 seconds to accept the connection and at most 25 seconds per call in total. Answer quickly and do
  long work afterwards.

Cobe News delivers **at least once**: if the response gets lost on the way, the same message comes again – with the same
`id`.

### Signature (HMAC) {#webhook-signatur}

With "Sign (HMAC-SHA256)" the receiver checks that a call comes from Cobe News and is unchanged. Recommended – above all
without an own auth header.

1. In the drawer, switch on "Sign (HMAC-SHA256)".
2. Click "Generate" (or enter an own secret with at least 16 characters).
3. Copy the secret and enter it at the receiver – after saving it is never shown again.
4. Save.

This is how Cobe News computes it:

1. `ts` = current Unix time in seconds as text, e.g. `1793102403`. It is in `X-Cobe-Timestamp`.
2. Message = `ts`, a dot, then the **raw bytes** of the body: `"<X-Cobe-Timestamp>.<body>"`.
3. HMAC-SHA256 over this message with the secret (UTF-8) as key, as lowercase hex.
4. `X-Cobe-Signature: sha256=<hex>`.

Every attempt is signed anew (new timestamp); the `id` stays the same.

The receiver should:

- check the signature over the **raw body bytes** – not over JSON it parsed and serialised again (other spacing or
  `ü` instead of "ü" give another signature),
- compare in **constant time**,
- accept only timestamps that differ by at most a few minutes (e.g. 5) – so old calls cannot be replayed; keep both
  clocks in sync with NTP,
- remember `id` or `X-Cobe-Delivery` and drop a second delivery.

### Verifying the signature: examples {#signatur-pruefen}

**Python** (standard library only). `body` are the raw bytes, e.g. `request.get_data()` in Flask,
`await request.body()` in FastAPI or `request.body` in Django. The headers must be readable regardless of case – they
are in these frameworks.

```python
import hashlib
import hmac
import time

SECRET = b"the-secret-from-cobe-news"
TOLERANCE = 300  # seconds


def verify(headers, body: bytes) -> bool:
    ts = headers.get("X-Cobe-Timestamp", "")
    sig = headers.get("X-Cobe-Signature", "")
    if not (ts.isascii() and ts.isdigit()) or abs(time.time() - int(ts)) > TOLERANCE:
        return False
    mac = hmac.new(SECRET, ts.encode() + b"." + body, hashlib.sha256)
    return hmac.compare_digest(("sha256=" + mac.hexdigest()).encode(), sig.encode())
```

**Node.js** (no packages) – a small receiver on port 8081. With Express, take the raw bytes instead of `JSON`:
`express.raw({ type: "application/json" })`.

```js
const crypto = require("node:crypto");
const http = require("node:http");

const SECRET = process.env.COBE_SECRET ?? "";
const TOLERANCE = 300; // seconds
const seen = new Map(); // X-Cobe-Delivery -> time

function verify(headers, rawBody) {
  const ts = headers["x-cobe-timestamp"] ?? "";
  const sig = headers["x-cobe-signature"] ?? "";
  if (!/^\d+$/.test(ts) || Math.abs(Date.now() / 1000 - Number(ts)) > TOLERANCE) return false;
  const expected = "sha256=" + crypto.createHmac("sha256", SECRET).update(ts + ".").update(rawBody).digest("hex");
  const a = Buffer.from(expected);
  const b = Buffer.from(sig);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

http.createServer((req, res) => {
  const chunks = [];
  req.on("data", (c) => chunks.push(c));
  req.on("end", () => {
    const raw = Buffer.concat(chunks); // the raw bytes
    if (!verify(req.headers, raw)) {
      res.writeHead(401).end();
      return;
    }
    const id = req.headers["x-cobe-delivery"];
    if (!seen.has(id)) {
      seen.set(id, Date.now());
      const msg = JSON.parse(raw);
      console.log(msg.type, msg.total, msg.stories.map((s) => s.title));
    }
    res.writeHead(204).end();
  });
}).listen(8081);
```

**PowerShell** (Windows PowerShell 5.1 and PowerShell 7) – the check as a function, below it a small receiver with
`HttpListener` on port 8082 (on Windows, start it as administrator).

```powershell
function Test-CobeSignature {
    param(
        [string] $Secret,
        [string] $Timestamp,
        [string] $Signature,
        [byte[]] $Body,
        [int] $ToleranceSeconds = 300
    )
    [long] $ts = 0
    if ($Timestamp -notmatch '^[0-9]+$' -or -not [long]::TryParse($Timestamp, [ref] $ts)) { return $false }
    if ([math]::Abs([DateTimeOffset]::UtcNow.ToUnixTimeSeconds() - $ts) -gt $ToleranceSeconds) { return $false }

    $data = [byte[]]([Text.Encoding]::UTF8.GetBytes("$Timestamp.") + $Body)
    $hmac = [Security.Cryptography.HMACSHA256]::new([Text.Encoding]::UTF8.GetBytes($Secret))
    try { $hash = $hmac.ComputeHash($data) } finally { $hmac.Dispose() }
    $expected = [Text.Encoding]::ASCII.GetBytes('sha256=' + (-join ($hash | ForEach-Object { $_.ToString('x2') })))
    $given = [Text.Encoding]::ASCII.GetBytes($Signature)

    # compare in constant time
    if ($expected.Length -ne $given.Length) { return $false }
    $diff = 0
    for ($i = 0; $i -lt $expected.Length; $i++) { $diff = $diff -bor ($expected[$i] -bxor $given[$i]) }
    return $diff -eq 0
}

$secret = $env:COBE_SECRET
$seen = @{}
$listener = [Net.HttpListener]::new()
$listener.Prefixes.Add('http://+:8082/')
$listener.Start()
while ($listener.IsListening) {
    $ctx = $listener.GetContext()
    $ms = [IO.MemoryStream]::new()
    $ctx.Request.InputStream.CopyTo($ms)
    $body = $ms.ToArray()   # the raw bytes
    $h = $ctx.Request.Headers
    if (-not (Test-CobeSignature -Secret $secret -Timestamp $h['X-Cobe-Timestamp'] -Signature $h['X-Cobe-Signature'] -Body $body)) {
        $ctx.Response.StatusCode = 401
    } else {
        $id = $h['X-Cobe-Delivery']
        if (-not $seen.ContainsKey($id)) {
            $seen[$id] = Get-Date
            $msg = [Text.Encoding]::UTF8.GetString($body) | ConvertFrom-Json
            Write-Host $msg.type $msg.total
        }
        $ctx.Response.StatusCode = 204
    }
    $ctx.Response.Close()
}
```

In all three examples the receiver remembers the `id` in memory only. In production it belongs in a database or a cache
with an expiry (e.g. one day).

### Own auth header {#webhook-auth-header}

If the receiver requires a sign-in (e.g. n8n with "Header Auth"), Cobe News sends a fixed header with every call.

1. Switch on "Own auth header".
2. Enter the "Header name" – `Authorization` is prefilled, `X-Api-Key` is common as well.
3. Enter the "Value", e.g. `Bearer …`. It is stored encrypted and never shown again.
4. Save.

The name consists of letters, digits and hyphens (at most 64 characters). Not allowed are headers Cobe News sets itself
or that change the request (e.g. `Host`, `Content-Type`, `Content-Length`, `User-Agent`, `Cookie`) and anything starting
with `X-Cobe-`. The value consists of ASCII characters – no accents.

If the URL moves to another host, another port or from https to http, you have to enter the HMAC secret and the header
value again. A stored secret never goes to a new target unasked.

### Options: http and proxy {#webhook-optionen}

**"Allow unencrypted (http)"** – off by default; then Cobe News only takes `https://` URLs. Switch it on only for a
target in your own, trusted network: over http, stories, signature and auth header cross the network in clear text.

**"Through the proxy (HTTPS_PROXY)"** – only matters when `HTTPS_PROXY` is set on the server. For a new webhook the
switch is off – in the form as well as through the API (a call without `use_proxy`). Channels saved before keep their
setting.

- **Off:** Cobe News connects directly. The name is resolved once, the address is checked (see
  [Allowed targets](#webhook-ziele)) and exactly that address is connected to. Right for internal targets like n8n.
- **On:** the call goes through the proxy, and the proxy resolves the name. Cobe News then only checks addresses written
  directly in the URL. Right for services on the internet when your network only reaches out through the proxy.

Teams, Slack, Discord, Telegram, Mattermost, ntfy and Gotify always go through the proxy when one is set. The Threema
Gateway and Threema Broadcast have their own switch "Through the proxy" (on by default).

### Allowed targets {#webhook-ziele}

**Teams and Slack** only take URLs on `hooks.slack.com`, `*.webhook.office.com`, `*.logic.azure.com` and
`*.powerplatform.com` by default. An admin adds further hosts to `WEBHOOK_HOSTS` in the [.env](term:envfile)
(comma-separated, exact or with `*.` for all names below). Discord, Telegram and Threema have fixed hosts; the generic webhook has
no host list.

**Internal addresses** are blocked for all channels by default – also for the webhook. Only public addresses are allowed.

Why? A webhook URL makes the server send requests to any target. Without the block, someone with admin access (or a
stolen admin session) could use it to reach services in the company network that are not reachable from outside
([SSRF](term:ssrf), server-side request forgery). The Docker host is especially delicate: services there often listen
only on `127.0.0.1` and take a request from there as "local" and therefore trusted.

You allow an internal target – e.g. n8n in the company network – deliberately with `WEBHOOK_PRIVATE_NETS`: a list of
addresses or networks in [CIDR](term:cidr) notation. To allow exactly one address, open `/opt/cobe-news/.env` on the
server and add this line:

```bash
WEBHOOK_PRIVATE_NETS=10.20.0.15/32
```

Then start the app with the new setting and check the channel with "Test":

```bash
cd /opt/cobe-news
docker compose up -d
```

Separate several entries with commas, e.g. `10.20.0.15/32,10.20.5.0/28`. An address without `/` counts as exactly that
one. Invalid entries are skipped silently – so check with "Test" after the restart.

**Blocked as long as the address is not in the list** – an entry in `WEBHOOK_PRIVATE_NETS` allows it:

- private addresses (`10.…`, `172.16–31.…`, `192.168.…`, IPv6 ULA and other non-public ranges),
- Cobe News' own Docker networks, e.g. a receiver in the network `edge`: `WEBHOOK_PRIVATE_NETS=172.31.250.50`,
- the Docker host: the container's gateway (`172.31.250.128` out of the box), with Docker Desktop `192.168.65.0/24`.

**Always blocked**, even when the address is in the list:

- loopback (`127.0.0.0/8`, `::1`),
- link-local (`169.254.0.0/16` including the cloud metadata address `169.254.169.254`, `fe80::/10`) and AWS's metadata
  address for IPv6 (`fd00:ec2::254`),
- "this network" or "any" (`0.0.0.0/8`, `::`) and multicast,
- the same addresses hidden in IPv6 notations (IPv4-mapped, NAT64, 6to4 …),
- names that stand for the Docker host, e.g. `host.docker.internal`, `gateway.docker.internal` or
  `host.lima.internal`. A target on the Docker host only works by its address.

`127.0.0.1` in a webhook URL would be Cobe News' own container, not your server. A service on the server is reached
through the Docker host's address (see [below](#webhook-testen)).

> [!WARNING]
> An address in `WEBHOOK_PRIVATE_NETS` is allowed without further checks. Enter only exactly the targets you need
> (preferably `/32`), no large ranges like `10.0.0.0/8` or `0.0.0.0/0`.

The name in a URL is resolved once, checked, and exactly that address is connected to. A name that later points to
another address cannot get around the check that way (DNS rebinding). If a blocked address is written directly in the
URL, saving already refuses it; if a name points to a blocked address, sending reports "Target not allowed".

### Testing a webhook {#webhook-testen}

Before the real receiver is ready, a small test receiver shows you what arrives.

**Option 1: a public request-bin service.** Such services give you an https URL and show every call with headers and
body. This works without changing the `.env`, because the target is public. The service sees the content, though – test
messages contain the newest story, channel and rule names and the address of your installation. Use a test secret there
and delete the channel afterwards.

**Option 2: an own receiver on a machine in the LAN.** This Python script (standard library only) takes calls on port
8080, checks the signature when `COBE_SECRET` is set, drops duplicates and prints every message. Save it as
`receiver.py`:

```python
import hashlib
import hmac
import json
import os
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

SECRET = os.environ.get("COBE_SECRET", "").encode()  # empty: channel without a signature
PORT = int(os.environ.get("PORT", "8080"))
TOLERANCE = 300  # seconds
seen = set()  # X-Cobe-Delivery already handled


def verify(headers, body: bytes) -> bool:
    ts = headers.get("X-Cobe-Timestamp", "")
    sig = headers.get("X-Cobe-Signature", "")
    if not (ts.isascii() and ts.isdigit()) or abs(time.time() - int(ts)) > TOLERANCE:
        return False
    mac = hmac.new(SECRET, ts.encode() + b"." + body, hashlib.sha256)
    return hmac.compare_digest(("sha256=" + mac.hexdigest()).encode(), sig.encode())


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if SECRET and not verify(self.headers, body):
            print("signature wrong or too old")
            self.send_response(401)
            self.end_headers()
            return
        delivery = self.headers.get("X-Cobe-Delivery", "")
        if delivery in seen:
            print("duplicate, dropped:", delivery)
        else:
            seen.add(delivery)
            msg = json.loads(body)
            print(msg["type"], msg["total"], [s["title"] for s in msg["stories"]])
        self.send_response(204)
        self.end_headers()


HTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
```

Start it (the secret from the channel's drawer; without a signature leave out `COBE_SECRET`):

```bash
COBE_SECRET='the-secret-from-cobe-news' python3 receiver.py
```

Then in Cobe News – assuming the machine has the address `10.20.0.15`:

1. Add `WEBHOOK_PRIVATE_NETS=10.20.0.15/32` to the `.env` and run `docker compose up -d` (see
   [Allowed targets](#webhook-ziele)).
2. Create a channel "Webhook", "Target URL" `http://10.20.0.15:8080/`.
3. Switch on "Allow unencrypted (http)", leave "Through the proxy" off.
4. Optionally "Sign (HMAC-SHA256)" with the same secret as when starting the script.
5. Save and click "Test". A line with `news.test` appears in the terminal.

Nothing arrives? Does the machine's firewall allow port 8080? If the channel shows "Target not allowed", the entry in
`WEBHOOK_PRIVATE_NETS` is wrong or the app was not restarted.

**Receiver on the Docker host itself:** `127.0.0.1` does not work – that would be Cobe News' own container, and
loopback is always blocked. Instead:

- **Linux:** the script listens on `0.0.0.0` (as above). As the target, use the machine's LAN address or the
  container's gateway (`172.31.250.128` out of the box) and enter exactly that address in `WEBHOOK_PRIVATE_NETS`.
- **Docker Desktop:** services that listen only on the machine's `127.0.0.1` are reached by the container through the
  address behind `host.docker.internal`, usually `192.168.65.254`. Use that address in the URL and enter it in
  `WEBHOOK_PRIVATE_NETS` – Cobe News always refuses the name `host.docker.internal` itself.

After the test: delete the channel and remove the entry from `WEBHOOK_PRIVATE_NETS` again (then `docker compose up -d`
once more).

## Rules {#regeln .admin}

Rules decide *what* goes to which channels. You find them under [*Settings → Channels & rules*](/settings/rules), tab
"Rules". Create at least one channel first.

### Creating a rule {#regel-anlegen}

1. Tab "Rules" → "New rule".
2. Leave "Rule active" switched on.
3. Give it a **name**, e.g. "Critical to SOC".
4. Choose the **language** (Deutsch or English) – messages come in this language.
5. Choose the **channels** – at least one, several are possible. "Create a new channel" leads to the channels.
6. Under "What is sent?", switch on one or more kinds (see below).
7. Choose the **severities** (critical and high by default; empty = all) and, for security stories, the **sources**
   (empty = all) and the **topics** (empty = every story, see [Topics in rules](#regel-themen)) – and if needed
   **systems**, **keywords** and **Do not send if it contains** (see [Systems, keywords and exclusions](#regel-systeme)).
8. Save.

In the list, the switch on the right turns a rule on and off; the pencil opens it, the bin deletes it. A rule without a
channel sends nothing.

### Kinds {#regel-arten}

| Kind (in the code) | In the interface | What comes | Severities / sources |
|---|---|---|---|
| `news` | "Security stories" | new stories of the news feed | both apply |
| `vendor_vuln` | "Vulnerability affects one of our systems" | a new vulnerability affects an entered version or a followed product without a version | severities apply |
| `vendor_version` | "New version / EOL coming" | newer version in the [release line](term:releaseline), end of support in less than 6 months, a [warning](/docs/vendor-news#eol-vorwarnung) 90 and 30 days before the end of support of each version entered, end of support reached | do not apply |
| `vendor_change` | "Advisory changed" | a vendor revised an advisory about a followed product: new fixed version, other severity, range, KEV, withdrawn ([more](/docs/vendor-news#aenderungen)) | severities apply |
| `source_health` | "Source disturbed or dead" | a source becomes disturbed or dead – and back to normal; once per change of state | do not apply |

"Advisory changed" is new and has to be switched on in a rule **explicitly** – existing rules do not get the kind. It
is sent only when the advisory concerns or concerned your entered versions (without a version: every change). The
message says briefly what changed, the effect on your versions first, e.g. "Revision 2: PAN-OS 11.2.4-h23: now affected
(before: not affected) – fix 11.2.4-h30". A revision comes once per channel.

The warnings before the end of support (90 and 30 days) are part of "New version / EOL coming": existing rules with
this kind get them without a change. Notices about [watched CVEs](#cves-beobachten) never go through rules and
channels, only to the person who watches.

Vendor News reports each vulnerability once per product and version. What is already known when a newly entered version
is first checked is on the page, but not sent. More in [Vendor News](/docs/vendor-news#ueberblick) and
[Source health](/docs/news-quellen#quellen-gesundheit).

### Dry run {#probelauf}

Before you save or widen a rule: **"Dry run"** at the bottom of the rule editor shows what it would have brought.

1. Choose the period: last day, last 7 or last 30 days.
2. Click "Dry run".

The rule is checked **as it is in the form right now** – saved or not – against the stored stories, Vendor News events
and source state changes, with the same logic as the real sending (as if a channel had been linked all along). The
result:

- the number of matches and a list of the newest (title, time, severity and why it matches: kind, severity, source,
  topic, team, the systems and keywords it matched),
- how many **messages** that would have been – what arrives within the same minute comes in one round, from 4 stories on
  as one [summary](#einmal-pro-kanal) –, on average a day and on the busiest day,
- the warning **"This channel would be flooded"** when one day would have had more than 20 messages.

The dry run shows what the rule **covers**: it also counts older stories that gained a system or topic only later and
quietly – at the first matching after an update or a catalogue change, say. The rule does not send those; new ones it
does.

The dry run sends nothing and writes nothing: no "sent" mark, no change to rule or channel. It runs read-only and with a
time limit; if it takes too long, choose a shorter period. If the form changes afterwards, the result fades – just run
it again. Admins only.

### Topics in rules {#regel-themen}

For security stories a rule can also require **topics** ([what they mean](/docs/news-quellen#themen)), e.g. "Critical
to SOC" only for *Actively exploited* and *Exploit published*.

- **One is enough:** the story needs one of the chosen topics – **and** must also match severities and sources. Empty
  means: every story, as before. Existing rules have no topics and behave unchanged.
- **Topic comes later:** many topics are settled only after arrival – the CVE is added to the KEV catalogue, the
  [details from the source](/docs/news-quellen#details-aus-der-quelle) say "exploited" or "no fix", CISA rates "poc".
  A story that arrived after the rule was saved and gets a required topic only afterwards is sent **then** – with the
  next round, **once** per channel, never twice (not even when another topic is added later). Older stories stay out,
  as described under [Only new stories](#nur-neues).
- **No flood from a recompute:** when many stories get a topic at once because every story's topics are computed
  again – an exploit collection is switched on or loaded for the first time, an update changes the topic rules –, Cobe
  News shows the topic on them (filter, badge) but does **not** send them for it. The same goes for "Exploit published"
  that rests only on a collection's initial load. A topic from an event of the story's own (a new KEV entry, a new
  entry of a collection, details arriving) is still sent once.
- **Security stories only:** topics do not apply to Vendor News events and source health.
- **Widening:** removing topics or choosing more is a [widened filter](#nur-neues) – what only matches because of it
  comes from the change on.
- The [dry run](#probelauf) checks the topics too and names, for each match, the topic it matches by; the
  [delivery log](#protokoll-inhalt) shows the topics of every story sent, the [audit log](/docs/betrieb#protokoll) every
  change of a rule's topics.

### Systems, keywords and exclusions {#regel-systeme}

**Systems** and **keywords** ("Concerns") and **Do not send if it contains** turn "everything critical" into a rule for
exactly what concerns you. Example "only Palo Alto, only critical":

1. New rule, kind "Security stories" (and, if you like, "Vulnerability affects one of our systems").
2. **Severities:** *Critical* only.
3. **Systems:** "All products of Palo Alto Networks" – or single products such as *PAN-OS*.
4. Optionally **Do not send if it contains:** *webinar*.
5. Start the [dry run](#probelauf), save.

- **Systems** come from the **whole catalogue**, not only from the followed products. A vendor covers all of its
  products – also those the catalogue gets later. A story matches when
  - its [source details](/docs/news-quellen#details-aus-der-quelle) concern the product (CSAF, NVD CPE, CVE record;
    "not affected" does not count), or
  - its title or teaser names the product or the vendor (whole words, "PAN-OS" also as "PAN OS", a product also
    without its vendor in front: "Chrome" for *Google Chrome*). Names made of ordinary words – *Exchange*, *Panorama*,
    *Expedition*, *Teams* – count only when the vendor is named as well ("Microsoft Exchange"), so that "The
    expedition into the dark web" is no Palo Alto story. A few well-known ones (Exchange, Outlook, Teams, Edge,
    Windows, Zoom, Spring Framework …) also count in the context of a security story: "Exchange-Lücke", "critical flaw
    in Exchange", "Zoom fixes flaws", "Windows 11", "Edge browser". A vendor's name as a place or a term does not count
    ("Palo Alto city hall", "PALO ALTO, Calif.", "Threat Intel").
  - A story that names **only the vendor** ("Zyxel warns of attacks") matches "All products of Zyxel", not a single
    Zyxel product. A name several products of a vendor share counts for the product it is the name of: "PAN-OS" is
    PAN-OS, not Panorama; the longer name wins ("NGINX Plus" is not nginx as well).
- **Our products (from Vendor News)** is at the very top of the picker: every product Cobe News follows in
  [Vendor News](/docs/vendor-news) – as if each were chosen on its own (details or title/teaser), plus own products
  added by CPE through their details. The list of now counts: a product followed later counts for stories that arrive
  **from then on** (or get it from then on, through details that arrive later, say) – older stories about it are not
  sent afterwards. A product you no longer follow (switched off or removed) no longer counts. Following no product:
  nothing matches. "Match" names the product ("Match: PAN-OS").
- **One vendor is one**, however the catalogue spells it: "VMware" and "Broadcom (VMware)", "Apache" and "Apache
  Software Foundation", "LANCOM" and "LANCOM Systems" show as one group, "All products" covers all of them. An owner in
  parentheses makes none: "CyberArk (Palo Alto Networks)" does not belong to Palo Alto Networks.
- **Keywords:** your own words, Enter or a comma adds one (at most 30, 2–60 characters each). One is enough, as a whole
  word in the title or teaser, case and accents ignored; a blank and a hyphen are the same ("Citrix Bleed" finds
  "Citrix-Bleed"), and so are typographic hyphens and apostrophes ("PAN‑OS", "Let’s Encrypt"). Plain text, no patterns.
- **Systems or keywords:** one of them is enough – **and** severities, sources, topics and teams apply as well. Both
  empty: no restriction, as before.
- **Do not send if it contains:** if the title or teaser has one of these words, this rule never sends the story –
  whatever else matches.
- **Vendor News:** systems apply to vulnerabilities, new versions and revised advisories as well (by their product;
  "Our products": every followed product). Keywords and exclusions apply to security stories only; source health knows none of them.
- **Details come later:** a story that matches only through details that arrive later comes then – once. When the
  **catalogue** learns a product or a name (a catalogue update), older stories are not sent because of it.
- A product the catalogue no longer knows shows as "no longer in the catalogue" in the rule and matches nothing – never
  "everything". Remove it.
- The message says why it comes: **"Match: PAN-OS"** (or the keyword) in the mail and the cards; the webhook gets the
  field `match`.
- **Without an admin too:** the same systems are a filter of the [news list](/docs/news-quellen#suchen-filtern), part of
  your own [desktop notifications](#desktop-einschalten) (with keywords and exclusions) and of
  [vendor news of my products](#meine-produkte-was) – for every person themselves.

### Limiting to teams {#regel-teams}

When [Teams](/docs/anmeldung#teams) is on, a rule has a **Teams** field. Empty means: all products. With teams the rule
reports Vendor News events (`vendor_vuln`, `vendor_version`, `vendor_change`) only for the products of these teams. Security stories and
source health have no product – the field does not apply to them. When a product is newly assigned to a team, its
events come from then on, not the older ones; removing the team filter works like [widening a rule](#nur-neues).

### Only new stories – no flood of old ones {#nur-neues}

A rule only sends what arrives **after** it was saved or switched on. Older stories are not sent afterwards – with one
exception that can be switched off per rule:

- **Report older stories once they are actively exploited** (a switch of the rule, on by default, also for existing
  rules): when CISA (KEV) or ENISA (EUVD) newly lists a vulnerability as exploited, a story that was there before
  comes as well – from the backlog, from before the rule, or sent when it was not yet known as exploited. This happens
  at most once per story and channel, and only when the catalogue's entry is fresh. A catalogue source switched on
  just now or read for the first time therefore brings no old entries. All other filters of the rule apply: who chose
  only *Critical* does not get a high story this way either.

Otherwise:

- **New or re-enabled rule:** counts from that moment. What arrived while it was off does not come. The order of
  arrival decides: a story from a fetch that was running when you saved comes along.
- **Channel added to a rule later:** gets only what arrives afterwards.
- **Widened filter** (more severities, sources, topics, kinds, systems or keywords, one exclusion word less): what only
  matches because of it comes from the change on. What matched before and is still open keeps coming. If an older story
  changes **after** the change in exactly what was widened, so that only now does it match – it is rated up into a new
  severity, a newly chosen source brings it fresh, it gains a newly chosen topic or system through an event of its own,
  its title now names a new keyword –, it comes. A change of anything else brings no old story: if you added *High*, a
  story that was high before does not come just because a further source brings it or its details arrive.
- **Newly switched-on source:** the older stories it brings with its first fetch are not sent – only what arrives fresh
  afterwards. This also holds for stories other sources stored already and that it only carries ("also in"): the list
  shows them under its name, a rule for this source only does not get them, and its rating does not raise them.
- **Rated higher by a further source:** if a further source brings the same story (same address or same title) fresh
  and rates it higher, the story takes the higher severity – only upwards, as with an update by its own source.
- **Vendor News rated higher:** if a finding is rated higher later, "Now rated higher: …" follows (see
  [Vendor News](/docs/vendor-news)) – a rule covering both levels gets a second message about the same finding this way.

### Once per channel, summary and retry {#einmal-pro-kanal}

- After every fetch round Cobe News looks at what is new. Every 10 minutes it also checks everything – so a story that
  was rated higher in the meantime follows as well.
- Each story goes out **at most once per channel** – even when several rules send it to the same channel. Only when it
  is later [newly listed as exploited](#nur-neues) does it come once more.
- **Up to 3** stories of a round come one by one (oldest first). **More** come as **one summary**: the 10 most
  important, the rest counted – first actively exploited and critical ones, then what concerns your products, then by
  severity and the newest first. Rules with different languages get separate messages.
- The channels are served side by side. If a channel fails, its stories stay open and come with the next try – after
  2, 4, 8 … minutes, at most 6 hours (see [Testing, errors and pause](#kanal-testen)).
- Each message is marked as sent right after it went out. If the process dies exactly in between, it comes again; a
  webhook recognises it by the same `id`.

## Delivery log {#zustellprotokoll .admin}

The delivery log shows **every attempt to deliver** to a channel with its outcome. You find it under
[*Settings → Channels & rules*](/settings/rules?tab=log), tab "Delivery log" (all channels), and in a channel's drawer,
tab "Log" (only that channel).

In the channel list a small badge shows the last 24 hours: "Last delivery ok 3 h ago" (green) or "3 failures in 24 h"
(yellow when something got through afterwards; red when nothing did). Tests do not count for it.

### What it holds {#protokoll-inhalt}

| Kind | When |
|---|---|
| Rule | a rule's message to a channel – every automatic retry and every "Send again" as another attempt of the same delivery |
| Forward | a [team forward](#weiterleiten) |
| Weekly review | a [weekly review](#wochenrueckblick) mail to a person |
| Test | "Test" of a channel |

Per delivery: the channel (with the name it had then – also after it was deleted), what was sent (story, event or
finding with its title, stories with their topics; for a summary the listed ones and how many in all), the rules, time,
attempt and outcome:

| Outcome | Meaning |
|---|---|
| Delivered | accepted (HTTP 2xx or accepted by the mail server) |
| Partly delivered | the mail server took the mail but not for every recipient – they are named with its answer |
| HTTP 4xx/5xx | the receiver refused – with the status |
| Timeout | no answer in time |
| Blocked by the egress guard | the target is not allowed (see [Allowed targets](#webhook-ziele)) – nothing was sent |
| SMTP error | the mail server refused – with its reply code (e.g. 550) when it gave one |
| Error | DNS, TLS, connection, secret unreadable … |

Filter by channel, outcome ("Failures only" or one kind of failure), kind and period (24 hours, 7 or 30 days). The
arrow on the right opens all attempts of a delivery, with a short error text and the duration – and whether only this
message or only some recipients were affected. "Last automatic attempt" means Cobe News does not try it again by
itself.

**Never in the log:** the content of a message, webhook URLs (not even their path), tokens, the ntfy topic, the HMAC
secret, auth headers, SMTP credentials and the receiver's answers. The error text is cleaned on top: addresses only
with their host, anything that looks like a token or an e-mail address replaced. The only exception are the recipients
of an email channel the mail server did not accept. A **forward** holds neither sender nor comment – only team and
story. A **weekly review** names the person who got it (only admins see the log), never the mail. **Personal ways**
(vendor news of my products) belong to each person and are not in the log – the bottom of the tab shows only their
numbers of the last 24 hours.

### Send again {#erneut-senden}

A failed delivery of a rule has **"Send again"**. It sends the same stories to the same channel again, now – the same
way with the egress check; a generic webhook gets the same `id` when it is the same message.

- **Right away:** the channel's pause after failures does not apply – you ask it explicitly. Quiet hours exist only for
  personal ways, never for channels.
- **If it arrives,** it counts as sent (the next round does not send it again), and the channel's error and pause end as
  after a successful test. **If it fails,** everything stays as the round left it – it is still retried automatically.
- **Never twice:** if Cobe News is sending to this channel itself right now, the click waits until that is done and
  sends only what is still missing.
- **Only once:** if the delivery has arrived meanwhile (also through an automatic retry), another click sends nothing.
  What the channel got meanwhile is not sent again; if the stories were deleted meanwhile, there is nothing to send.
- **Throttled:** the same channel at most every 5 seconds, at most 20 times in 10 minutes per admin.

Tests, forwards and weekly reviews cannot be sent again: repeat a test with "Test", a forward is sent again by the
person (their comment is not stored), the weekly review retries by itself.

### Retention {#protokoll-aufbewahrung}

Entries are kept **30 days** and pruned every hour (at most 200,000 entries, the oldest first). The log is part of the
[backup](/docs/sicherung#ueberblick) – it holds no secrets and is small. For monitoring, `/metrics` counts the attempts
by kind, channel type and outcome (`cobe_news_delivery_attempts_total`) and each channel's failures of the last 24 hours
(`cobe_news_channel_delivery_failures_24h`) – without names or addresses (see [API](/docs/api#metriken-liste)).
