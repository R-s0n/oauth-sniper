Plan for Detecting Azure AD B2C Identity Provider Usage in Websites
Introduction
Identifying whether a given website uses Azure Active Directory B2C (Azure AD B2C) for authentication can be achieved by scanning the site’s public-facing content and login flows for telltale markers. Azure AD B2C is a cloud identity provider that uses custom domains or Microsoft endpoints (with tenant IDs and policy names) to handle user sign-in. The goal is to outline an automated scanning strategy – agnostic to implementation in Python or Go – that flags these markers using only unauthenticated, public access to the site. The focus here is on how to reliably detect Azure B2C usage by crawling and analyzing target web pages.
Key Identification Techniques for Azure B2C
To recognize Azure B2C, the tool will leverage multiple detection methods in combination:
•	Scanning for Azure B2C Endpoint Patterns: Azure B2C login flows redirect users to specific URL patterns. Look for any references to known Azure B2C domains or endpoints in the HTML, scripts, or links:
•	The presence of b2clogin.com in URLs is a strong indicator. Azure AD B2C now uses <tenant>.b2clogin.com as the base for its auth endpoints[1]. For example, an authorization request might go to:

 	https://your-tenant.b2clogin.com/your-tenant.onmicrosoft.com/<policy-name>/oauth2/v2.0/authorize
 	or use a query parameter ?p=<policy-name>[2].
•	Older B2C implementations (now deprecated) used login.microsoftonline.com with a tenant domain and policy. For instance:

 	https://login.microsoftonline.com/your-tenant.onmicrosoft.com/<policy-name>/oauth2/v2.0/authorize?p=<policy-name>
 	Such URLs containing onmicrosoft.com plus a policy name (or p= query) indicate Azure B2C usage[3].
•	Custom domain wrappers: Many companies use a custom domain for the B2C endpoint (e.g. https://login.contoso.com/...). In these cases, the URL often still contains the tenant’s .onmicrosoft.com path segment and the B2C policy name[4]. For example:

 	https://login.contoso.com/contoso.onmicrosoft.com/B2C_1_SignIn/oauth2/v2.0/authorize
 	The scanner should flag any URL containing .onmicrosoft.com coupled with oauth2/v2.0 or policy identifiers, as this combination is unique to Azure AD B2C user flows.
•	Search for “B2C_1” (or similar) in URLs or HTML. By convention, Azure AD B2C user flows (policies) are often named with a prefix like B2C_1_ (e.g. B2C_1_SignUpSignIn). If the site’s links or scripts contain strings matching B2C_1, it suggests an Azure B2C policy name. For instance, an app’s config might include an authority URL like .../B2C_1_SignUpSignIn[5].
•	Crawling and Following “Sign-In” Links: The tool will crawl the target website’s pages (as an unauthenticated user) to discover any login entry points:
•	Identify navigation elements or buttons labeled “Login”, “Sign In”, “Account”, etc. If these are standard <a> links, extract their href. If they are buttons or script-triggered, note associated script functions or targets.
•	Follow redirects: When a login link is clicked, many apps immediately redirect the browser to the identity provider. The scanner should simulate this by sending a request to the login URL or route. If a 302 redirect is encountered pointing to an external domain, examine the destination. A redirect to an address containing Azure B2C patterns (as described above) confirms the site is using Azure AD B2C for authentication.
o	Example: A site’s “Sign In” button might point to https://myapp.com/account/login. Hitting that page could return a 302 redirect to https://<tenant>.b2clogin.com/tenant.onmicrosoft.com/B2C_1_SignIn/oauth2/v2.0/authorize?...[2]. The tool would capture this redirect and recognize the Azure B2C endpoint.
•	Crawl common login paths: If no explicit login link is found on the main page, the tool can attempt known common paths (like /login, /signin, /account/signin) and observe responses. Many frameworks using Azure AD B2C will redirect unauthenticated requests on those paths to Azure B2C. Even without a visible link, this approach can trigger the Azure B2C redirect flow.
•	Inspecting Client-Side Code for MSAL or Config: Modern single-page applications often use Microsoft’s Authentication Library (MSAL) for Azure AD B2C. The presence of MSAL-related configuration in the page can be a giveaway:
•	Scan JavaScript variables and initialization code for an authority URL pointing to Azure B2C. For example, MSAL config objects might appear in the source. A config might include:

 	auth: {  
   clientId: "<GUID>",  
   authority: "https://<tenant>.b2clogin.com/<tenant>.onmicrosoft.com/B2C_1_SignUpSignIn",  
   ...  
}
 	Such an authority string clearly indicates Azure B2C (containing b2clogin.com and a policy name)[5]. The scanner can search downloaded HTML and script files for substrings like b2clogin.com or the tenant’s .onmicrosoft.com domain.
•	Look for global JS objects commonly used by MSAL. In some cases, tools like Wappalyzer detect Azure B2C by checking for MSAL-specific variables in the page script (e.g. Msal.Authority or a msalConfig object) that hold B2C configuration[6]. The crawler can similarly parse the page for these known patterns (for example, a msalConfig.auth.authority field).
•	Check for included script libraries related to Azure AD. If the site loads Microsoft authentication scripts or SDKs (for example, references to msal.js or Azure AD B2C SDKs), that’s a supporting clue. However, these may be bundled, so focusing on config values is more direct.
•	Heuristic Content Checks: Additional clues might be gleaned from the page content:
•	Hidden form fields or HTML meta tags that reference Azure endpoints (some frameworks include hidden inputs for redirect URIs or tenant IDs on the login form page).
•	Error messages or text (though rare to see without triggering a login, some pages might mention “Azure AD B2C” in their content or JavaScript comments if not scrubbed).
•	Cookies are generally less useful here, since Azure B2C cookies (e.g. x-ms-cpim-* cookies) are set on the B2C domain, not the application domain. An unauthenticated scan won’t have those unless it actually follows the redirect to B2C (which we typically won’t fully do, we stop at identifying the redirect).
By combining these methods – pattern matching in static content, dynamic crawling of login flows, and script analysis – the tool can robustly detect Azure AD B2C usage on a target site.
Proposed Scanning Workflow
Bringing the above techniques together, the tool will operate in stages for each target URL:
1.	Initial Page Fetch: Use an HTTP client to retrieve the target page’s HTML. Parse this HTML (e.g. with an HTML parser) to search for authentication-related links or scripts. Immediately scan the raw HTML/text for any Azure B2C fingerprints (keywords like b2clogin.com, login.microsoftonline.com, .onmicrosoft.com, B2C_1 etc.). If any such substring is found, record a positive detection with the context (e.g. found in a script tag or href). For instance, finding a script config containing ...b2clogin.com/.../B2C_1_... strongly indicates Azure B2C[5].
2.	Link Crawling for Login Pages: If not already detected in step 1, find candidate login links:
3.	Examine all <a> tags and buttons. Look for link text or IDs suggesting login (e.g., <a href="/login">Sign In</a> or <button id="loginBtn">Login</button>).
4.	For each candidate link or route, perform a request. This may be a GET to the URL or the URL might be a full external link.
o	If it’s a relative link (same domain), fetch it and allow redirects. If a redirect response is received:
o	Check the Location header of the redirect for Azure B2C patterns. A Location containing b2clogin.com or login.microsoftonline.com with a policy query is a direct confirmation[1][2].
o	The tool can choose not to follow beyond the Azure domain; just the presence of that redirect URL is enough to mark the site as using Azure B2C.
o	If the login link is already an absolute URL (possibly pointing to a custom domain like login.company.com), analyze that URL for B2C traits (does it contain .onmicrosoft.com and look like the formats above?). If uncertain, the tool can send a HEAD request to that URL to see if it responds like Azure B2C (for example, Azure B2C authorize endpoints typically respond with a 200 and an HTML login page if accessed, but we might not need to fully fetch it).
5.	In cases where the login interface is triggered by JavaScript (not a simple anchor tag), the tool might not automatically find it via static HTML. For example, a SPA could have a button that calls login() in JavaScript which in turn uses MSAL to redirect. To handle this, the tool can fall back on the earlier script analysis: if MSAL config was found (e.g. a global authority setting), we already have evidence of Azure B2C. Additionally, the tool could be extended with a headless browser to click the button, but that might be beyond a “balanced” approach. Initially, focusing on static analysis plus explicit links/redirects should cover the majority of cases.
6.	Detection of Custom Domains: If a custom domain for Azure B2C is in use, the scanning logic from steps 1 and 2 still applies, but it requires recognizing the pattern:
7.	The login link might be an external domain that is not obviously Microsoft-owned. For example, https://login.examplecorp.com/signin might be the front door to Azure B2C. Upon visiting or redirect, however, the URL often includes the tenant ID or domain. Azure B2C custom domains usually embed the tenant’s domain in the path (as shown in Microsoft’s documentation)[4]. The scanner should therefore check any external login URL for substrings like .onmicrosoft.com or known B2C query parameters (p= or B2C_1). If those appear in the URL string, we can confidently classify it as Azure B2C.
8.	In scenarios where the custom domain flow is completely opaque (e.g. if the site uses a proxy or completely white-labels the IdP, which is uncommon), detection is harder. However, most B2C implementations will reveal the connection either in HTML or via the redirect URL as described.
9.	Compilation of Results: For each site scanned, the tool will aggregate any findings:
10.	If one or more of the above checks yields a positive match (e.g. found a B2C endpoint reference or saw a redirect to Azure B2C), mark the site as “Uses Azure AD B2C for login”. Optionally, the tool can note which evidence was found (e.g. “detected b2clogin.com authorize URL in page script” or “login redirect to Azure AD B2C endpoint observed”).
11.	If no B2C indicators are found, mark it as “No Azure B2C usage detected” (with the caveat that it could be using a different IdP or a fully custom auth).
Throughout this process, only public, unauthenticated access is used – essentially mimicking a new user visiting the site and clicking “Login.” This aligns with the requirement to use “the same access that an unauthenticated client would have” (no special credentials or backend access needed).
Additional Considerations
•	False Positives: The patterns chosen (like b2clogin.com, onmicrosoft.com, B2C_1) are quite specific to Azure AD B2C. It’s unlikely for non-B2C sites to accidentally contain these in their code. Nonetheless, the tool could cross-verify multiple signals to increase confidence. For example, seeing both “onmicrosoft.com” and “oauth2/v2.0/authorize” in a URL is a strong combo indicating Azure B2C[3]. The plan’s “balanced approach” means we use enough indicators to be confident, without being so strict that we miss legitimate cases.
•	Efficiency and Depth: The crawling should be kept reasonably shallow to remain efficient. Typically, the home page and maybe one dedicated login page are sufficient. We don’t need to crawl the entire site. The user can configure depth or specific URLs if needed (“I can adjust those”), but a good default is: fetch the main page, and if needed one layer of the login page.
•	Technology Agnostic Implementation: While the logic is language-neutral, a practical implementation might use:
•	Python: Use requests to fetch pages (with redirect tracking), and BeautifulSoup or similar to parse HTML for links and scripts. For script content, Python can search the HTML text (and possibly loaded JS files) for the known patterns.
•	Go: Use the built-in net/http client to fetch pages, and an HTML parsing library (or regex for simpler pattern matching) to find links. Go’s concurrency could help scan many sites in parallel. If needed, headless browsing can be done with tools like Chrome DP or rod, but the initial approach avoids heavy browser automation.
•	In both cases, the emphasis is on string matching and HTTP redirect analysis, which are straightforward in either language.
•	Testing and Tuning: It would be wise to test the tool on a known list of Azure B2C-using websites (for example, some sites listed by technology trackers use Azure B2C) to ensure the detection logic works. According to technology usage stats, many sites (including government and enterprise sites) use Azure AD B2C[7][8]. Using such real examples will help fine-tune the crawler (for example, ensuring we catch cases where the login link might not be obvious).
By employing the above strategy, the tool will systematically identify Azure AD B2C identity provider usage on any target URL provided. It balances static analysis (looking at page content) with a bit of dynamic crawling (following links/redirects), all within the reach of an unauthenticated web client. This plan ensures comprehensive coverage of the common telltale signs of Azure B2C while remaining efficient and generic enough to implement in Python, Go, or similar languages.
References
•	Microsoft Documentation – Azure AD B2C Endpoint Formats: Azure B2C uses distinct URL patterns (including tenant domain and policy) on login requests[3][2]. Custom domains still include the tenant’s onmicrosoft.com identifier in the path[4], which is a key clue for detection.
•	Justin Yoo’s Blazor Example – Azure B2C Config Snippet: Demonstrates an app’s configuration containing a B2C authority URL (with b2clogin.com, tenant domain, and policy name)[5], which a scanner could catch in the client-side code.
•	Microsoft Learn – Migration from login.microsoftonline.com: Confirms that any reference to the older login.microsoftonline.com with a B2C policy parameter should be replaced by b2clogin.com[7] – thus, finding either format in a site’s code indicates Azure AD B2C integration.
________________________________________
[1] [2] [3] [4] [6] [7] [8] Migrate applications and APIs to b2clogin.com - Azure AD B2C | Microsoft Learn
https://learn.microsoft.com/en-us/azure/active-directory-b2c/b2clogin
[5] AuthN-ing Blazor WASM with Azure AD B2C | DevKimchi
https://devkimchi.com/2022/09/23/authn-ing-blazor-wasm-with-azure-ad-b2c/
