// PLCs with no write access observed in either direction. This is the integrity
// baseline: the write edge comes only from observed protocol writes, so a PLC
// here was never seen being written to. It is either correctly isolated, or the
// capture missed its engineering access. Compare against the sites' documented
// maintenance windows and hunt the gap, and use this list as the reward list:
// everything NOT on it has a write path (queries 02 and 03).
//
// Returns the PLC nodes themselves so the Explore canvas draws them. OPTIONAL
// MATCH keeps a zero-row result from erroring out (this BloodHound Cypher
// engine returns "resource not found" for empty result sets).
OPTIONAL MATCH (plc:Purdue_PLC)
WHERE NOT (plc)-[:Purdue_CanWrite]-()
RETURN plc
ORDER BY coalesce(plc.purdue_level, 9), plc.name
LIMIT 100
