"""Read projections. All IDs are scoped to the live snapshot."""

NODE = ".id,.label,.name,.description,.date,.edition,.source,.source_url,.locator,.revision,.path"
DETAIL = f"""MATCH (n:VoyLive) WHERE n.id=$id OR n.alias=$id
    RETURN n{{{NODE},.text,.owner,.control_type,.annotated_by,.url,.warning,.original_id,
             .ref_id,.caveat,.snapshot}} AS item"""
MITIGATIONS = f"""MATCH (:VoyLive:VoyTechnique {{id:$id}})<-[r:MITIGATES]-(m)
    WHERE $owner='ANY' OR coalesce(m.owner,'UNKNOWN')=$owner
    RETURN m{{{NODE},owner:coalesce(m.owner,'UNKNOWN'), applicability:r.description,
              assertion:r.locator}} AS item ORDER BY m.id"""
CASES = f"""MATCH (:VoyLive:VoyTechnique {{id:$id}})-[r:DEMONSTRATED_BY]->(c)
    WITH c,r ORDER BY r.position
    WITH c, collect(r{{.step_id,.description,.position,.tactic,.leads_to}}) AS steps
    RETURN c{{{NODE},steps:steps}} AS item
    ORDER BY item.id"""
TACTICS = f"""MATCH (n:VoyLive:VoyTechnique)-[:ACHIEVES]->(t)
    WHERE t.id=$id OR toLower(t.name)=toLower($id)
    RETURN n{{{NODE}}} AS item ORDER BY n.id"""
CHILDREN = """MATCH (:VoyLive:VoyTechnique {id:$id})<-[:SPECIALIZES]-(n)
    RETURN n{.id,.name} AS item ORDER BY n.id"""
CONTROLS = """MATCH (:VoyLive:VoyOWASPVuln {id:$id})-[:HAS_CONTROL]->(n)
    RETURN n{.id,.text,.owner,.control_type,.annotated_by,.source_url,.locator,.edition} AS item ORDER BY n.id"""
CLAIMS = """MATCH (risk:VoyLive:VoyOWASPVuln)-[:CITES]->(ref)
    WHERE $id IS NULL OR risk.id=$id
    OPTIONAL MATCH (ref)-[p:SUGGESTS]->(t)
    RETURN {risk:risk.id,risk_name:risk.name,
        reference:ref{.id,.kind,.ref_id,.original_id,.name,.warning,.url,.source_url,
                      .revision,.locator,.path,.edition,.caveat},
        candidate:t{.id,.label,.name,.description,.edition,.source_url,.locator},
        proposal:p{.id,.method,.score,.evidence,.status,.note}} AS item
    ORDER BY risk.id,ref.id,t.id"""
LOOKUP = """MATCH (n:VoyLive:VoyTechnique) WHERE n.id IN $ids
    OPTIONAL MATCH (n)-[:ACHIEVES]->(t)
    WITH n,collect(DISTINCT t.name) AS tactics
    RETURN n{.id,.name,.source_url,.edition,tactics:tactics} AS item"""
LEXICAL = """CALL db.index.fulltext.queryNodes('voy_text',$phrase,{limit:20})
    YIELD node,score WHERE node:VoySearch
    RETURN node.id AS id,score ORDER BY score DESC,id"""
VECTOR = """CALL db.index.vector.queryNodes('voy_vectors',20,$vector)
    YIELD node,score WHERE node:VoySearch
    RETURN node.id AS id,score ORDER BY score DESC,id"""
READY = """MATCH (s:VoyState {id:'voy'}),(p:VoySnapshot {id:s.active})
    WHERE p.embedding_model=$model AND p.dimensions=$dim AND p.template=$template
    RETURN p.id AS id"""
NEIGHBORS = """MATCH (n:VoyLive)-[r]-(m) WHERE n.id IN $frontier
    RETURN DISTINCT startNode(r).id AS start,endNode(r).id AS end,
           r.id AS id,type(r) AS type,r.source AS source,r.edition AS edition,
           r.source_url AS source_url,r.locator AS locator,coalesce(r.status,'source') AS status,
           m{.id,.label,.name,.text} AS neighbor
    ORDER BY id LIMIT 101"""
