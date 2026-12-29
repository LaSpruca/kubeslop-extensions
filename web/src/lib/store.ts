import { getCollection, getEntry, type CollectionEntry } from 'astro:content';

export type Listing = CollectionEntry<'listings'>['data'];
export type Version = Listing['versions'][number];

/** A path on this site, under its base. */
export function href(path = ''): string {
  return `${import.meta.env.BASE_URL.replace(/\/$/, '')}/${path.replace(/^\//, '')}`;
}

export const REPOSITORY = 'https://github.com/LaSpruca/kubeslop-extensions';

export async function everything() {
  const listings = (await getCollection('listings')).map((entry) => entry.data);
  return Promise.all(listings.map(async (listing) => ({ listing, page: await getEntry('pages', listing.id) })));
}

export async function changelog(id: string, version: string) {
  return getEntry('changelogs', `${id}@${version}`);
}

/** What goes in kubeslop's Helm values to install it: the same as its Extensions page offers. */
export function snippet(listing: Listing): string {
  return `extensions:\n  - id: ${listing.id}\n    version: ${listing.versions[0].version}\n    config: {}\n`;
}

export function digest(version: Version): string {
  return version.package.split('@')[1] ?? '';
}

export function repository(version: Version): string {
  return version.package.split('@')[0];
}

type Rule = { apiGroups?: string[]; resources?: string[]; verbs?: string[] };

/** A manifest's permissions, in the words the Extensions page uses. */
export function permissions(manifest: Record<string, any>) {
  const p = manifest.permissions ?? {};
  const rules: Rule[] = p.kubernetes ?? [];
  return {
    kubernetes: rules.map((rule) => ({
      what: (rule.resources ?? []).map((r) => (rule.apiGroups?.some((g) => g && g !== '*') ? `${r}.${rule.apiGroups!.join(',')}` : r)).join(', '),
      verbs: rule.verbs ?? [],
    })),
    secrets: Boolean(p.secrets),
    authenticate: Boolean(p.authenticate),
    http: (p.http ?? []) as string[],
    credentials: (p.credentials ?? []) as string[],
    limits: (manifest.limits ?? {}) as { memory?: string; timeout?: string },
  };
}
