# Z-yron Web

Next.js 15 + React 19 frontend for the Z-yron security operations platform.

## Local development

From the repository root:

```bash
cd apps/web
npm install
npm run dev
```

Open http://localhost:3000.

## Production build

```bash
cd apps/web
npm run build
npm run start
```

## Motion

The landing experience uses GSAP + ScrollTrigger for the pinned, scroll-scrubbed emblem sequence. The animation respects `prefers-reduced-motion`.

## Current scope

The command surface is a frontend preview with illustrative status and activity data. It does not launch scans or claim live backend state. Connect it to the API only after authentication, authorization, and API response contracts are implemented.
