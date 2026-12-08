import { useMemo, useRef, useState } from 'react'
import { useVirtualizer } from '@tanstack/react-virtual'
import { useReactTable, getCoreRowModel, flexRender, createColumnHelper } from '@tanstack/react-table'
import type { Finding, SecurityPolicy } from '../types'
import { SEVERITY_ORDER, formatServices } from '../types'
import FindingBadge from './FindingBadge'

const columnHelper = createColumnHelper<SecurityPolicy>()

const NO_FINDINGS: Finding[] = []
const ROW_HEIGHT = 30

const list = (v: string[] | null | undefined) => (v && v.length ? v.join(', ') : 'any')

function buildColumns(worstByRule: Map<string, string>, showRulebase: boolean, showApps: boolean) {
  return [
    columnHelper.accessor('position', { header: '#', cell: info => info.getValue() }),
    ...(showRulebase
      ? [columnHelper.accessor('rulebase', { header: 'Rulebase', cell: info => info.getValue() ?? '' })]
      : []),
    columnHelper.accessor('name', { header: 'Name', cell: info => info.getValue() || info.row.original.id }),
    columnHelper.accessor(r => list(r.source.zones), { id: 'src_zones', header: 'From' }),
    columnHelper.accessor(r => list(r.source.addresses), { id: 'source', header: 'Source' }),
    columnHelper.accessor(r => list(r.destination.zones), { id: 'dst_zones', header: 'To' }),
    columnHelper.accessor(r => list(r.destination.addresses), { id: 'destination', header: 'Destination' }),
    columnHelper.accessor(r => formatServices(r.services), { id: 'services', header: 'Service' }),
    ...(showApps
      ? [columnHelper.accessor(r => list(r.applications?.filter(a => a !== 'any')), { id: 'apps', header: 'Application' })]
      : []),
    columnHelper.accessor('action', {
      header: 'Action',
      cell: info => (
        <span style={{ color: info.getValue() === 'allow' ? '#16a34a' : '#dc2626', fontWeight: 600 }}>
          {info.getValue()}
        </span>
      ),
    }),
    columnHelper.accessor('enabled', { header: 'Enabled', cell: info => (info.getValue() ? 'Yes' : 'No') }),
    columnHelper.display({
      id: 'findings',
      header: 'Findings',
      cell: info => {
        const sev = worstByRule.get(info.row.original.id)
        return sev ? <FindingBadge severity={sev} /> : null
      },
    }),
  ]
}

export default function PolicyTable({
  policies,
  findings = NO_FINDINGS,
  onRowClick,
}: {
  policies: SecurityPolicy[]
  findings?: Finding[]
  onRowClick?: (policy: SecurityPolicy) => void
}) {
  const [filter, setFilter] = useState('')

  const worstByRule = useMemo(() => {
    const m = new Map<string, string>()
    for (const f of findings) {
      if (f.entity_type !== 'security_policy') continue
      const cur = m.get(f.entity_id)
      if (!cur || SEVERITY_ORDER.indexOf(f.severity) < SEVERITY_ORDER.indexOf(cur)) m.set(f.entity_id, f.severity)
    }
    return m
  }, [findings])

  const columns = useMemo(() => {
    const showRulebase = new Set(policies.map(p => p.rulebase ?? '')).size > 1
    const showApps = policies.some(p => (p.applications ?? []).some(a => a !== 'any'))
    return buildColumns(worstByRule, showRulebase, showApps)
  }, [policies, worstByRule])

  const filtered = useMemo(() => {
    if (!filter) return policies
    const search = filter.toLowerCase()
    return policies.filter(p =>
      [
        p.name ?? '',
        p.id,
        p.action,
        p.rulebase ?? '',
        ...p.source.addresses,
        ...p.destination.addresses,
        ...p.source.zones,
        ...p.destination.zones,
        formatServices(p.services),
        ...(p.applications ?? []),
      ].some(v => v.toLowerCase().includes(search)),
    )
  }, [policies, filter])

  const table = useReactTable({ data: filtered, columns, getCoreRowModel: getCoreRowModel() })
  const rows = table.getRowModel().rows

  // Only render the rows in view: policies can have thousands of rules.
  const scrollRef = useRef<HTMLDivElement>(null)
  const virtualizer = useVirtualizer({
    count: rows.length,
    getScrollElement: () => scrollRef.current,
    estimateSize: () => ROW_HEIGHT,
    overscan: 20,
  })
  const items = virtualizer.getVirtualItems()
  const padTop = items.length ? items[0].start : 0
  const padBottom = items.length ? virtualizer.getTotalSize() - items[items.length - 1].end : 0
  const colCount = table.getVisibleLeafColumns().length

  return (
    <div>
      <div style={{ marginBottom: '12px' }}>
        <input
          type="text"
          placeholder="Filter by name, address, zone, service…"
          value={filter}
          onChange={e => setFilter(e.target.value)}
          style={{ padding: '8px 12px', border: '1px solid #d1d5db', borderRadius: '6px', fontSize: '14px', width: '340px' }}
        />
      </div>
      <div ref={scrollRef} style={{ overflow: 'auto', maxHeight: 'calc(100vh - 210px)', border: '1px solid #d1d5db' }}>
        <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '13px' }}>
          <thead style={{ position: 'sticky', top: 0, zIndex: 1 }}>
            {table.getHeaderGroups().map(hg => (
              <tr key={hg.id}>
                {hg.headers.map(h => (
                  <th key={h.id} style={{ background: '#f3f4f6', borderBottom: '1px solid #d1d5db', borderRight: '1px solid #e5e7eb', padding: '8px', textAlign: 'left', whiteSpace: 'nowrap' }}>
                    {flexRender(h.column.columnDef.header, h.getContext())}
                  </th>
                ))}
              </tr>
            ))}
          </thead>
          <tbody>
            {padTop > 0 && (
              <tr style={{ height: padTop }}>
                <td colSpan={colCount} />
              </tr>
            )}
            {items.map(vi => {
              const row = rows[vi.index]
              return (
                <tr
                  key={row.id}
                  onClick={() => onRowClick?.(row.original)}
                  style={{
                    height: ROW_HEIGHT,
                    cursor: onRowClick ? 'pointer' : 'default',
                    background: !row.original.enabled ? '#f9fafb' : undefined,
                    opacity: !row.original.enabled ? 0.6 : 1,
                  }}
                >
                  {row.getVisibleCells().map(cell => (
                    <td
                      key={cell.id}
                      title={typeof cell.getValue() === 'string' ? (cell.getValue() as string) : undefined}
                      style={{ borderBottom: '1px solid #e5e7eb', borderRight: '1px solid #f3f4f6', padding: '6px 8px', maxWidth: '220px', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}
                    >
                      {flexRender(cell.column.columnDef.cell, cell.getContext())}
                    </td>
                  ))}
                </tr>
              )
            })}
            {padBottom > 0 && (
              <tr style={{ height: padBottom }}>
                <td colSpan={colCount} />
              </tr>
            )}
          </tbody>
        </table>
      </div>
      <div style={{ marginTop: '8px', fontSize: '12px', color: '#6b7280' }}>
        Showing {filtered.length} of {policies.length} rules
      </div>
    </div>
  )
}
