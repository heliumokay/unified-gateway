"""Read-only display of component source freshness and honest coverage gaps."""
CATALOG_PIN='component-epochs/1'
NAMES={'primary_lifecycle','inbound_lifecycle'}


def source(state,now):
    high=state.get('high_watermark',0);cursor=state.get('cursor',0);stamp=state.get('last_success_ms',0)
    if any(type(v) is not int or v<0 for v in (high,cursor,stamp)):raise ValueError('component_state_counters')
    age=max(0,now-stamp) if stamp else None
    obs=state.get('source_observation',{})
    return {'source_id':state.get('source_id'),'source_epoch':state.get('component_epoch'),
            'source_mode':'ephemeral','status':state.get('status','new'),'cursor':cursor,'high_watermark':high,
            'cursor_distance':max(0,high-cursor),'last_success_ms':stamp,'last_success_age_ms':age,
            'stale':age is None or age>30000,'reconciliation_in_progress':False,
            'capture_incomplete':obs.get('capture_incomplete',True),'dropped_lower_bound':obs.get('dropped_lower_bound'),
            'counter_semantics':'lower_bound','authority':'sideband_observation'}


def coverage(c):
    rows=c.execute('SELECT source_name,source_id,reason,first_seq,last_seq,observed_at_ms FROM component_coverage ORDER BY observed_at_ms DESC LIMIT 101').fetchall()
    return {'gaps':[dict(r) for r in rows[:100]],'has_more':len(rows)>100,'absence_before_begin':'unknown'}
