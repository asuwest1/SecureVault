import type { FolderNode } from '@/api'

export interface FlatFolder extends FolderNode { path: string }

/** All folders in tree order, each with its full path. */
export function flattenFolders(nodes: FolderNode[], parent = ''): FlatFolder[] {
  return nodes.flatMap(n => {
    const path = parent ? `${parent} / ${n.name}` : n.name
    return [{ ...n, path }, ...flattenFolders(n.children, path)]
  })
}
