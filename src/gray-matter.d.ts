/**
 * Ambient types for gray-matter 4.x (CJS, no bundled types). Only the surface
 * used by manifest.ts is declared; the rest of the API is out of scope.
 */
declare module 'gray-matter' {
  interface GrayMatterFile<T = string> {
    data: Record<string, unknown>
    content: T
    excerpt?: string
    isEmpty?: boolean
    language?: string
    matter?: string
  }
  interface GrayMatterOptions {
    excerpt?: boolean | string
    excerpt_separator?: string
    language?: string
    delimiters?: string | [string, string]
  }
  function matter(input: string | Buffer, options?: GrayMatterOptions): GrayMatterFile<string>
  namespace matter {
    export { GrayMatterFile }
  }
  export = matter
}