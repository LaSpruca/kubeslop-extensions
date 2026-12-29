import { defineCollection } from 'astro:content';
import { file, glob } from 'astro/loaders';
import { z } from 'astro/zod';

// What scripts/build_index.py wrote: every listing that checks out, with each version's manifest.
const listings = defineCollection({
  loader: file('../build/store.json'),
  schema: z.object({
    id: z.string(),
    name: z.string(),
    owner: z.string(),
    description: z.string(),
    homepage: z.string(),
    keywords: z.array(z.string()),
    detect: z.array(z.object({ kind: z.object({ group: z.string(), plural: z.string() }) })),
    publicKey: z.string().optional(),
    versions: z.array(
      z.object({
        version: z.string(),
        package: z.string(),
        signature: z.string().optional(),
        privileged: z.boolean(),
        manifest: z.record(z.string(), z.any()),
      }),
    ),
  }),
});

// extensions/<id>/storepage.md: the product page. Its screenshots open the page and give the
// store's grid its picture.
const pages = defineCollection({
  loader: glob({ pattern: '*/storepage.md', base: '../extensions', generateId: ({ entry }) => entry.split('/')[0] }),
  schema: ({ image }) =>
    z.object({
      icon: image().optional(),
      screenshots: z.array(z.object({ src: image(), alt: z.string() })).default([]),
    }),
});

// extensions/<id>/changelog.v<version>.md: what changed in that version.
const changelogs = defineCollection({
  loader: glob({ pattern: '*/changelog.v*.md', base: '../extensions', generateId: ({ entry }) => entry.replace(/\/changelog\.v(.+)\.md$/, '@$1') }),
  schema: z.object({ date: z.coerce.date().optional() }),
});

export const collections = { listings, pages, changelogs };
