###PressReleased Changes:

##03/15/2026

Fixed iframe horizontal overflow on complex layouts (e.g. Washington Post):
- Injected CSS now applies `max-width: 100vw !important` to all elements, preventing fixed-width site containers from overflowing the iframe viewport
- Added `overflow-x: hidden` to `html` and `body` as a backstop

##03/03/2026

Memory usage fix — eliminates OOM crashes on large articles (e.g. Washington Post):
- `extractTitle` replaced with regex — removes one JSDOM instantiation on raw HTML
- `stripScripts` restructured to use regex as the primary path for all sites except Daily Mail and iNews (which still use JSDOM for CSS injection). Previously JSDOM was used for all sites with regex as fallback. On large pages (3MB+) this was causing SIGKILL from alwaysdata's per-process memory limit.

##02/24/2026

Archive fallback improvements:
- Rotate through all 6 archive domains (archive.ph → archive.is → archive.fo → archive.li → archive.vn → archive.md); previously stopped after 3
- Removed archive.today from rotation — it redirects to archive.ph so was wasting a retry slot

Archive content cleanup improvements:
- Removed "Content retrieved from archive service" banner from archive.ph results
- Stripped CSS keyframe percentage artifacts (e.g. "10%", "20%") that archive.ph renders as visible text nodes
- Removed archive.ph scroll-position anchor links (e.g. `archive.ph/abc#15%`) that appeared as stray dashes throughout articles; links with real text content are kept but delinked

##02/22/2026

Enlarged the article viewport zone
Text size adjustment buttons work better

##02/21/2026

Fixed news site bypass rules:
df.cl (Diario Financiero) — three-part fix: unhide hidden article body (#articleLock div), strip unrendered Mustache template syntax, strip site chrome (nav/footer/tickers/sidebars)
news24.com — added article-locked paywall detection to trigger archive fallback when snapshot available
caravanmagazine.in — archive fallback working (81KB snapshot)
theglobeandmail.com — archive fallback working
infrastructureinvestor.com — JS overlay paywall now stripped by site chrome stripping

General improvements:
Site chrome stripping added (stripSiteChrome) — removes nav, footers, headers, sidebars, cookie banners, market tickers, and ad slots from standard mode output
Archive.ph link rewriting bug fixed — decodeURIComponent was throwing on malformed % sequences in archive hrefs, now falls back gracefully
Paywall detection improved — added article-locked class, "Read this for free", "Unlock this story", "All your news for a great price" as soft-paywall indicators
DataDome detection infrastructure added — wsj.com routed through tlsclientwrapper (DataDome JS challenge still unbypassable server-side; archive fallback is the working path for WSJ)


##02/09/2026

Update-service fixed to recognize previously performed updates from bpc repo and no longer re-prompt the user to update at web page reload. 

##02/01/2026

##Make sure to update your docker-compose.yaml if you already have PressReleased running
#To update to the latest version it is advisable to delete your current PressReleased Server and start from scratch with the new server files.

PressReleased will now get updated bypass rules from Magnolia1234's git repo as they are released
Visiting the website will trigger a check for updates and prompt the user with them
docker-compose.yml modified to include DATA_DIR=/data env var and pressreleased-data volume so that you can save those updates and allow them to persist
Text Size Controls added
Manual "Check for Updates" button added
Auto-update with configurable frequency added (1h/6h/24h/weekly)
Translation layer filters browser-only fields from BPC extention rule updates
Archive Fallback System
Added <base target="_blank"> to all iframe content to prevent iframe nesting when clicking links loaded PressReleased inside iframe
Server marks content as incomplete if < 300 chars
Server includes textLength in API response
Frontend shows yellow warning: "Content may be incomplete"

Fixed news site bypass rules:
Daily Wire

Files Changed Summary:
File					Type
data-manager.js				New
update-service.js			New
server.js				Modified
bpc-rules.js				Modified
public/app.js				Modified
public/index.html			Modified
public/styles.css			Modified
public/service-worker.js		Modified
docker-compose.yml			Modified