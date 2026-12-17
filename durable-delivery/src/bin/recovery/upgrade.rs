//! Private, quiescent upgrade under the same advisory lock as the service.
use super::Journal;
use crate::{require, Result};
use serde::Deserialize;
use serde_json::Value;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    plan: String,
    generation: i64,
    revision: i64,
    apply: bool,
}

impl Request {
    fn fields(&self) -> Result<[i64; 6]> {
        require(self.plan.len() == 64 && self.plan.is_ascii())?;
        require(
            self.plan
                .bytes()
                .all(|x| x.is_ascii_hexdigit() && !x.is_ascii_uppercase()),
        )?;
        let mut values = [0; 6];
        for (index, text) in self.plan.as_bytes().chunks_exact(16).enumerate() {
            values[index] = u64::from_str_radix(std::str::from_utf8(text)?, 16)? as i64;
        }
        require(values[..4].iter().any(|x| *x != 0))?;
        values[4] = self.generation;
        values[5] = self.revision;
        Ok(values)
    }
}

impl Journal {
    pub fn upgrade(&mut self, request: Request) -> Result<Value> {
        let state = self.verified()?;
        let mut report = state.transition_inventory()?;
        let fields = request.fields()?;
        let mut tx = self.db.transaction()?;
        let present: bool = tx
            .query_one(
                "SELECT to_regclass('public.exchange_upgrade_v1') IS NOT NULL",
                &[],
            )?
            .get(0);
        if !present {
            require(request.generation == i64::try_from(state.generation)? + 1)?;
            require(request.revision == i64::try_from(state.revision)?)?;
            if request.apply {
                tx.batch_execute(
                    "CREATE TABLE public.exchange_upgrade_v1 (
                    h1 bigint NOT NULL, h2 bigint NOT NULL, h3 bigint NOT NULL, h4 bigint NOT NULL,
                    generation bigint NOT NULL, revision bigint NOT NULL)",
                )?;
                let [a, b, c, d, generation, revision] = fields;
                require(
                    tx.execute(
                        "INSERT INTO public.exchange_upgrade_v1 VALUES ($1,$2,$3,$4,$5,$6)",
                        &[&a, &b, &c, &d, &generation, &revision],
                    )? == 1,
                )?;
            }
        }
        if present || request.apply {
            let exact: bool = tx
                .query_one(
                    "SELECT c.relkind='r' AND c.relpersistence='p' AND c.relnatts=6
                       AND NOT c.relhassubclass AND NOT c.relhasrules AND NOT c.relhastriggers
                       AND NOT c.relrowsecurity AND NOT c.relispartition
                       AND (SELECT array_agg(a.attname::text ORDER BY a.attnum)
                          FROM pg_catalog.pg_attribute a WHERE a.attrelid=c.oid AND a.attnum>0
                           AND NOT a.attisdropped AND a.attnotnull AND NOT a.atthasdef
                           AND a.atttypid='int8'::regtype AND a.attidentity='' AND a.attgenerated='')
                            = ARRAY['h1','h2','h3','h4','generation','revision']
                     FROM pg_catalog.pg_class c WHERE c.oid='public.exchange_upgrade_v1'::regclass",
                    &[],
                )?
                .try_get(0)?;
            require(exact)?;
            let row = tx.query_one(
                "SELECT h1,h2,h3,h4,generation,revision FROM public.exchange_upgrade_v1",
                &[],
            )?;
            for (index, value) in fields.iter().enumerate() {
                require(row.try_get::<_, i64>(index)? == *value)?;
            }
        }
        report["migrated"] = Value::Bool(present || request.apply);
        state.transition_inventory()?;
        tx.commit()?;
        Ok(report)
    }
}
