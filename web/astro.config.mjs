// @ts-check
import { defineConfig } from 'astro/config';
import { satteri } from '@astrojs/markdown-satteri';
import { safeMarkdown } from './src/lib/safe-markdown.mjs';

// Served from GitHub Pages at /kubeslop-extensions/. STORE_SITE and STORE_BASE move it, for a
// store run from a fork or its own domain.
export default defineConfig({
  site: process.env.STORE_SITE ?? 'https://laspruca.github.io',
  base: process.env.STORE_BASE ?? '/kubeslop-extensions',
  trailingSlash: 'always',
  outDir: '../site',
  image: {
    // Every image gets a srcset, so a phone doesn't download what a 4K screen needs, and keeps
    // its aspect ratio while it loads. Markdown images in pages included.
    layout: 'constrained',
    responsiveStyles: true,
    breakpoints: [360, 480, 640, 800, 960, 1280, 1600, 1920, 2400],
  },
  markdown: {
    // Listings come from anybody's pull request, and the pages are served from the store's own
    // origin: their Markdown gets no raw HTML and no links other than http(s), mailto and relative.
    processor: satteri({ mdastPlugins: [safeMarkdown] }),
    shikiConfig: { themes: { light: 'github-light', dark: 'github-dark' } },
  },
  vite: {
    // The listings live beside the site, in ../extensions, and its data in ../build.
    server: { fs: { allow: ['..'] } },
  },
});
