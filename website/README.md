# CTFProof product website

The site documents the Windows CLI and links to published GitHub releases. It runs as static HTML, CSS and a small script for the illustrated review. No challenge files are accepted by the site.

Use Node.js 24 and run the following from the repository root.

~~~powershell
npm --prefix website ci
npm --prefix website run dev
~~~

Open the /CTFProof-v1/ path shown by Astro. To verify the production output:

~~~powershell
npm --prefix website run build
npm --prefix website run preview
~~~

The Pages workflow builds only the website, uploads website/dist, and deploys when a website change reaches main. The production URL is https://nithinraj070.github.io/CTFProof-v1/.
