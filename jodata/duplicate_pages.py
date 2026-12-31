"""Bounded duplicate-group planning. No filesystem writes or deletion authority.

The SQL fragment current must come from trusted application code, never user input.
"""

def duplicate_group_page(db, current, roots, progress, *, limit=240):
    """Bounded priority pass, then keyset sweep of all current exact hash groups.
    This is planning only; a cursor is never evidence of deletion authority.
    """
    if type(limit) is not int or not 1 <= limit <= 240:
        raise ValueError("DUPLICATE_PAGE_LIMIT")
    phase = progress.get("next_phase", "priority")
    cursor = progress.get("next_group_cursor")
    if phase not in ("priority", "sweep"):
        phase, cursor = "priority", None
    if cursor is not None and not (isinstance(cursor, list) and len(cursor) == 2
            and isinstance(cursor[0], str) and len(cursor[0]) == 64
            and all(c in "0123456789abcdef" for c in cursor[0])
            and type(cursor[1]) is int and 0 < cursor[1] <= (1 << 63) - 1):
        phase, cursor = "priority", None
    where = ""
    params = list(roots)
    if phase == "sweep" and cursor is not None:
        where = " AND (h.full_sha256>? OR (h.full_sha256=? AND h.size>?))"
        params.extend((cursor[0], cursor[0], cursor[1]))
    order = ("(count(DISTINCT h.device)>=3) DESC, "
             "coalesce(max(CASE WHEN h.link_count=1 THEN h.allocated_bytes END),0) DESC, "
             "h.size DESC,h.full_sha256" if phase == "priority"
             else "h.full_sha256,h.size")
    rows = db.execute(f"""SELECT h.full_sha256,h.size,count(DISTINCT h.device || ':' || h.inode)
        {current}{where} GROUP BY h.full_sha256,h.size HAVING count(DISTINCT h.device || ':' || h.inode)>1
        ORDER BY {order} LIMIT ?""", (*params,limit)).fetchall()
    return phase, cursor, rows


def duplicate_next_page(phase, cursor, rows, processed, *, limit=240):
    """Advance only across groups whose bounded review has finished."""
    if phase not in ("priority", "sweep"):
        raise ValueError("DUPLICATE_PAGE_PHASE")
    if type(limit) is not int or not 1 <= limit <= 240:
        raise ValueError("DUPLICATE_PAGE_LIMIT")
    if type(processed) is not int or not 0 <= processed <= len(rows):
        raise ValueError("DUPLICATE_PAGE_PROGRESS")
    if phase == "priority":
        return {"next_phase":"sweep", "next_group_cursor":None,
                "sweep_reached_end":False}
    if processed == len(rows) and len(rows) < limit:
        return {"next_phase":"priority", "next_group_cursor":None,
                "sweep_reached_end":True}
    return {"next_phase":"sweep",
            "next_group_cursor":list(rows[processed-1][:2]) if processed else cursor,
            "sweep_reached_end":False}
