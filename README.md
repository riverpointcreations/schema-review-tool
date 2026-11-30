# Free SEO Tools

Two free tools, shown as tabs on one page (`index.html`):

## Schema Scanner
A client-side schema.org structured-data scanner. Crawl a website (or paste a page's HTML) to see what JSON-LD, microdata, and RDFa it has, get suggested fixes, and copy a ready-made AI prompt to generate corrected markup.

Runs entirely in the browser — no backend, no AI credits, no data stored.

## Page Clarity Scanner (Applied GEO Consulting)
Checks whether a page makes its purpose obvious and answers a visitor's main question early. Enter a page URL and the question it should answer; it scores "Purpose is obvious" and "Answers the question early," and lists fixes ranked by impact.

This one needs a backend: `api/scan.js` (a Vercel serverless function) fetches the page server-side, extracts its text, and scores it — no AI calls, no data stored. It has basic protections against being pointed at private/internal addresses (SSRF).

## Usage
Open `index.html` in a browser for the Schema Scanner tab (works with no server). Deploy the whole folder to Vercel (or another host that runs `api/scan.js` as a serverless function) to use the Page Clarity Scanner tab too.
