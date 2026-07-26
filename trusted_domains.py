"""
trusted_domains.py
A large allowlist of well-known global domains that bypass the ML model.

Why this exists: malicious-URL training datasets are built by scraping reported
phishing/malware URLs (which frequently impersonate famous brands) and benign
URLs separately (which rarely happen to include the brand's actual root domain).
As a result, models trained this way often learn "brand name in URL = suspicious"
— which misfires on the real site, especially bare root domains with no path.
Production systems (Google Safe Browsing, corporate proxies, etc.) handle this
with exactly this kind of allowlist.
"""

from urllib.parse import urlparse

TRUSTED_DOMAINS = {
    # --- Search / general tech ---
    "google.com", "bing.com", "yahoo.com", "duckduckgo.com", "baidu.com",
    "yandex.com", "ask.com",

    # --- AI / ML companies and platforms ---
    "openai.com", "anthropic.com", "huggingface.co", "kaggle.com",
    "deepmind.com", "stability.ai", "midjourney.com", "perplexity.ai",
    "cohere.com", "replicate.com", "chatgpt.com",

    # --- Dev tools / cloud / infrastructure ---
    "github.com", "gitlab.com", "bitbucket.org", "githubusercontent.com",
    "stackoverflow.com",
    "stackexchange.com", "npmjs.com", "pypi.org", "docker.com",
    "kubernetes.io", "aws.amazon.com", "azure.microsoft.com",
    "cloud.google.com", "digitalocean.com", "heroku.com", "vercel.com",
    "netlify.com", "cloudflare.com", "atlassian.com", "jira.com",
    "confluence.com", "jenkins.io", "terraform.io", "ansible.com",
    "postman.com", "figma.com", "render.com", "railway.app",
    "supabase.com", "firebase.google.com", "mongodb.com", "redis.io",

    # --- Microsoft ecosystem ---
    "microsoft.com", "office.com", "live.com", "outlook.com", "xbox.com",
    "linkedin.com", "skype.com", "msn.com", "windows.com", "visualstudio.com",

    # --- Google ecosystem ---
    "gmail.com", "youtube.com", "drive.google.com", "docs.google.com",
    "android.com", "chrome.com", "blogspot.com", "googleusercontent.com",
    "waze.com", "meet.google.com",

    # --- Social media ---
    "facebook.com", "instagram.com", "twitter.com", "x.com", "reddit.com",
    "pinterest.com", "tumblr.com", "snapchat.com", "tiktok.com",
    "discord.com", "telegram.org", "whatsapp.com", "quora.com",
    "medium.com", "mastodon.social", "threads.net",

    # --- E-commerce ---
    "amazon.com", "amazon.in", "ebay.com", "walmart.com", "target.com",
    "etsy.com", "alibaba.com", "aliexpress.com", "flipkart.com",
    "myntra.com", "shopify.com", "bestbuy.com", "costco.com", "ikea.com",
    "nike.com", "adidas.com", "zara.com", "meesho.com", "snapdeal.com",

    # --- Banking / finance / payments ---
    "paypal.com", "bankofamerica.com", "chase.com", "wellsfargo.com",
    "hsbc.com", "citibank.com", "visa.com", "mastercard.com", "stripe.com",
    "sbi.co.in", "icicibank.com", "hdfcbank.com", "axisbank.com",
    "kotak.com", "americanexpress.com", "capitalone.com", "venmo.com",
    "square.com", "robinhood.com", "coinbase.com", "binance.com",
    "razorpay.com", "paytm.com", "phonepe.com",

    # --- Streaming / entertainment ---
    "netflix.com", "spotify.com", "hulu.com", "disneyplus.com",
    "primevideo.com", "twitch.tv", "soundcloud.com", "hotstar.com",
    "vimeo.com", "pandora.com", "audible.com",

    # --- News / media ---
    "nytimes.com", "bbc.com", "cnn.com", "reuters.com", "theguardian.com",
    "forbes.com", "bloomberg.com", "wsj.com", "timesofindia.com",
    "ndtv.com", "hindustantimes.com", "indianexpress.com", "npr.org",
    "washingtonpost.com", "apnews.com", "aljazeera.com", "economist.com",

    # --- Education / learning ---
    "wikipedia.org", "coursera.org", "udemy.com", "edx.org",
    "khanacademy.org", "codecademy.com", "w3schools.com",
    "geeksforgeeks.org", "leetcode.com", "hackerrank.com",
    "freecodecamp.org", "udacity.com", "brilliant.org", "duolingo.com",
    "scholar.google.com", "researchgate.net", "arxiv.org", "jstor.org",

    # --- Productivity ---
    "dropbox.com", "slack.com", "zoom.us", "notion.so", "trello.com",
    "asana.com", "monday.com", "evernote.com", "box.com", "airtable.com",
    "clickup.com", "miro.com", "canva.com", "docusign.com",

    # --- Major tech / hardware companies ---
    "apple.com", "samsung.com", "sony.com", "intel.com", "nvidia.com",
    "ibm.com", "oracle.com", "salesforce.com", "adobe.com", "sap.com",
    "cisco.com", "dell.com", "hp.com", "lenovo.com", "amd.com",
    "qualcomm.com", "asus.com", "lg.com", "panasonic.com", "xiaomi.com",
    "oneplus.com", "huawei.com",

    # --- Travel / airlines ---
    "booking.com", "airbnb.com", "expedia.com", "tripadvisor.com",
    "makemytrip.com", "indigo.in", "irctc.co.in", "goindigo.in",
    "airindia.com", "delta.com", "united.com", "emirates.com",
    "qatarairways.com", "lufthansa.com", "ryanair.com",

    # --- Government / institutional / non-profit ---
    "nih.gov", "nasa.gov", "who.int", "un.org", "europa.eu",
    "india.gov.in", "irs.gov", "usa.gov", "cdc.gov", "fbi.gov",
    "whitehouse.gov", "un.org", "unicef.org", "redcross.org",
    "wwf.org", "worldbank.org",

    # --- Misc infrastructure / web platforms ---
    "mozilla.org", "python.org", "w3.org", "wordpress.com", "wix.com",
    "squarespace.com", "godaddy.com", "namecheap.com", "letsencrypt.org",
    "archive.org", "cnet.com", "techcrunch.com", "theverge.com",
    "wired.com", "engadget.com", "producthunt.com", "ycombinator.com",
    "indeed.com", "glassdoor.com", "monster.com", "naukri.com",
    "zillow.com", "yelp.com", "tripadvisor.com", "opentable.com",
    "grubhub.com", "doordash.com", "ubereats.com", "uber.com", "lyft.com",
    "ola.cabs", "crex.com",

    # --- Gaming ---
    "steampowered.com", "epicgames.com", "ea.com", "ubisoft.com",
    "blizzard.com", "riotgames.com", "playstation.com", "nintendo.com",
    "roblox.com", "minecraft.net", "ign.com", "gamespot.com",

    # --- Health ---
    "webmd.com", "mayoclinic.org", "healthline.com", "nhs.uk",
    "medlineplus.gov", "clevelandclinic.org",

    # --- Weather ---
    "weather.com", "accuweather.com", "wunderground.com",

    # --- Sports ---
    "espn.com", "nba.com", "nfl.com", "fifa.com", "uefa.com",
    "cricbuzz.com", "espncricinfo.com", "olympics.com",

    # --- Automobile ---
    "tesla.com", "ford.com", "toyota.com", "bmw.com", "mercedes-benz.com",
    "honda.com", "hyundai.com", "tatamotors.com", "mahindra.com",

    # --- Telecom ---
    "verizon.com", "att.com", "t-mobile.com", "jio.com", "airtel.in",
    "vodafone.com", "vi.in", "bsnl.co.in",

    # --- Indian services ---
    "zomato.com", "swiggy.com", "bookmyshow.com", "policybazaar.com",
    "nykaa.com", "urbancompany.com", "cred.club", "groww.in",
    "zerodha.com", "upstox.com",

    # --- Universities ---
    "mit.edu", "stanford.edu", "harvard.edu", "berkeley.edu",
    "ox.ac.uk", "cam.ac.uk", "iitb.ac.in", "iitd.ac.in", "iitm.ac.in",
    "iisc.ac.in",

    # --- Browsers / operating systems ---
    "mozilla.com", "opera.com", "brave.com", "linux.org", "ubuntu.com",
    "debian.org", "apache.org", "nginx.org",
}


def get_registrable_domain(url: str) -> str:
    """Extracts the domain, stripping scheme, port, and leading www."""
    full = url if '://' in url else 'http://' + url
    netloc = urlparse(full).netloc.lower()
    netloc = netloc.split(':')[0]
    if netloc.startswith('www.'):
        netloc = netloc[4:]
    return netloc


def is_trusted_domain(url: str) -> bool:
    domain = get_registrable_domain(url)
    # Match exact domain OR any subdomain of a trusted root
    # (e.g. gemini.google.com should match because google.com is trusted)
    return any(domain == trusted or domain.endswith('.' + trusted) for trusted in TRUSTED_DOMAINS)
