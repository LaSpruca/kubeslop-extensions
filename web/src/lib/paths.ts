import { getCollection } from 'astro:content';

/** One page per listing, for getStaticPaths. */
export async function listingPaths() {
  return (await getCollection('listings')).map((entry) => ({ params: { id: entry.data.id }, props: { listing: entry.data } }));
}
