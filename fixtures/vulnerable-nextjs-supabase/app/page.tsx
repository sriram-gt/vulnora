export default function Page({ searchParams }: { searchParams: { q?: string } }) {
  const q = searchParams.q ?? "";
  // SEEDED FLAW: user input rendered as raw HTML.
  return <div dangerouslySetInnerHTML={{ __html: q }} />;
}

