use crate::entity::{Block, BlockCall, Inst, JumpTable, StackSlot, Value};
use crate::inst::{Callee, InstData, ValueList};
use crate::types::Type;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum ValueDef {
    Param(Block, u32),
    Result(Inst, u32),
    Alias(Value),
    Unused,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct ValueData {
    pub ty: Type,
    pub def: ValueDef,
}

#[derive(Clone, PartialEq, Eq, Hash, Debug, Default)]
pub struct BlockData {
    pub params: Vec<Value>,
    pub insts: Vec<Inst>,
    pub cold: bool,
    pub catch: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct BlockCallData {
    pub block: Block,
    pub args: ValueList,
}

#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct JumpTableData {
    pub cases: Vec<(u128, BlockCall)>,
    pub default: BlockCall,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct StackSlotData {
    pub size: u32,
    pub align: u32,
}

#[derive(Clone, PartialEq, Eq, Hash, Debug, Default)]
pub struct Body {
    pub values: Vec<ValueData>,
    pub insts: Vec<InstData>,
    pub results: Vec<ValueList>,
    pub blocks: Vec<BlockData>,
    pub layout: Vec<Block>,
    pub pool: Vec<Value>,
    pub block_calls: Vec<BlockCallData>,
    pub jump_tables: Vec<JumpTableData>,
    pub slots: Vec<StackSlotData>,
    pub shuffles: Vec<[u8; 16]>,
}

impl Body {
    pub fn entry(&self) -> Block {
        assert!(!self.layout.is_empty(), "body has no blocks");
        self.layout[0]
    }

    pub fn value_type(&self, value: Value) -> Type {
        self.values[value.index()].ty
    }

    pub fn list(&self, list: ValueList) -> &[Value] {
        &self.pool[list.range()]
    }

    pub fn inst_results(&self, inst: Inst) -> &[Value] {
        self.list(self.results[inst.index()])
    }

    pub fn block_params(&self, block: Block) -> &[Value] {
        &self.blocks[block.index()].params
    }

    pub fn block_call(&self, call: BlockCall) -> BlockCallData {
        self.block_calls[call.index()]
    }

    pub fn block_call_args(&self, call: BlockCall) -> &[Value] {
        self.list(self.block_calls[call.index()].args)
    }

    pub fn make_list(&mut self, values: &[Value]) -> ValueList {
        if values.is_empty() {
            return ValueList::EMPTY;
        }
        let start = self.pool.len();
        assert!(start + values.len() < u32::MAX as usize, "value pool overflow");
        self.pool.extend_from_slice(values);
        ValueList {
            start: start as u32,
            len: values.len() as u32,
        }
    }

    pub fn make_value(&mut self, ty: Type, def: ValueDef) -> Value {
        let value = Value::new(self.values.len());
        self.values.push(ValueData { ty, def });
        value
    }

    pub fn make_block(&mut self) -> Block {
        let block = Block::new(self.blocks.len());
        self.blocks.push(BlockData::default());
        block
    }

    pub fn make_block_call(&mut self, block: Block, args: &[Value]) -> BlockCall {
        let args = self.make_list(args);
        let call = BlockCall::new(self.block_calls.len());
        self.block_calls.push(BlockCallData { block, args });
        call
    }

    pub fn make_shuffle(&mut self, mask: [u8; 16]) -> u32 {
        if let Some(index) = self.shuffles.iter().position(|existing| *existing == mask) {
            return index as u32;
        }
        self.shuffles.push(mask);
        self.shuffles.len() as u32 - 1
    }

    pub fn make_jump_table(&mut self, cases: Vec<(u128, BlockCall)>, default: BlockCall) -> JumpTable {
        let table = JumpTable::new(self.jump_tables.len());
        self.jump_tables.push(JumpTableData { cases, default });
        table
    }

    pub fn make_slot(&mut self, size: u32, align: u32) -> StackSlot {
        let slot = StackSlot::new(self.slots.len());
        self.slots.push(StackSlotData { size, align });
        slot
    }

    pub fn append_block_param(&mut self, block: Block, ty: Type) -> Value {
        let index = self.blocks[block.index()].params.len();
        let value = self.make_value(ty, ValueDef::Param(block, index as u32));
        self.blocks[block.index()].params.push(value);
        value
    }

    pub fn make_inst(&mut self, data: InstData, result_types: &[Type]) -> Inst {
        let inst = Inst::new(self.insts.len());
        self.insts.push(data);
        let start = self.pool.len();
        assert!(start + result_types.len() < u32::MAX as usize, "value pool overflow");
        for (index, ty) in result_types.iter().enumerate() {
            let value = self.make_value(*ty, ValueDef::Result(inst, index as u32));
            self.pool.push(value);
        }
        let list = if result_types.is_empty() {
            ValueList::EMPTY
        } else {
            ValueList {
                start: start as u32,
                len: result_types.len() as u32,
            }
        };
        self.results.push(list);
        inst
    }

    #[inline]
    pub fn make_inst0(&mut self, data: InstData) -> Inst {
        let inst = Inst::new(self.insts.len());
        self.insts.push(data);
        self.results.push(ValueList::EMPTY);
        inst
    }

    #[inline]
    pub fn make_inst1(&mut self, data: InstData, ty: Type) -> (Inst, Value) {
        let inst = Inst::new(self.insts.len());
        self.insts.push(data);
        let start = self.pool.len();
        assert!(start < u32::MAX as usize, "value pool overflow");
        let value = self.make_value(ty, ValueDef::Result(inst, 0));
        self.pool.push(value);
        self.results.push(ValueList {
            start: start as u32,
            len: 1,
        });
        (inst, value)
    }

    #[inline]
    pub fn append_inst0(&mut self, block: Block, data: InstData) -> Inst {
        let inst = self.make_inst0(data);
        self.blocks[block.index()].insts.push(inst);
        inst
    }

    #[inline]
    pub fn append_inst1(&mut self, block: Block, data: InstData, ty: Type) -> Value {
        let (inst, value) = self.make_inst1(data, ty);
        self.blocks[block.index()].insts.push(inst);
        value
    }

    pub fn append_inst(&mut self, block: Block, data: InstData, result_types: &[Type]) -> Inst {
        let inst = self.make_inst(data, result_types);
        self.blocks[block.index()].insts.push(inst);
        inst
    }

    pub fn terminator(&self, block: Block) -> Option<Inst> {
        let last = *self.blocks[block.index()].insts.last()?;
        if self.insts[last.index()].is_terminator() {
            Some(last)
        } else {
            None
        }
    }

    #[inline]
    pub fn resolve(&self, mut value: Value) -> Value {
        let mut steps: usize = 0;
        while let ValueDef::Alias(target) = self.values[value.index()].def {
            value = target;
            steps += 1;
            assert!(steps <= self.values.len(), "alias cycle");
        }
        value
    }

    pub fn for_each_successor(&self, inst: Inst, mut f: impl FnMut(BlockCall)) {
        match &self.insts[inst.index()] {
            InstData::Jump { dest } => f(*dest),
            InstData::Brif { then_dest, else_dest, .. } => {
                f(*then_dest);
                f(*else_dest);
            }
            InstData::Switch { table, .. } => {
                let data = &self.jump_tables[table.index()];
                for case in &data.cases {
                    f(case.1);
                }
                f(data.default);
            }
            InstData::Invoke { normal, cleanup, .. } => {
                f(*normal);
                f(*cleanup);
            }
            _ => {}
        }
    }

    pub fn successors(&self, inst: Inst) -> Vec<BlockCall> {
        match &self.insts[inst.index()] {
            InstData::Jump { dest } => vec![*dest],
            InstData::Brif { then_dest, else_dest, .. } => vec![*then_dest, *else_dest],
            InstData::Switch { table, .. } => {
                let data = &self.jump_tables[table.index()];
                let mut out: Vec<BlockCall> = data.cases.iter().map(|case| case.1).collect();
                out.push(data.default);
                out
            }
            InstData::Invoke { normal, cleanup, .. } => vec![*normal, *cleanup],
            _ => Vec::new(),
        }
    }

    #[inline]
    pub fn for_each_successor_block(&self, block: Block, mut f: impl FnMut(Block)) {
        if let Some(inst) = self.terminator(block) {
            self.for_each_successor(inst, |call| f(self.block_calls[call.index()].block));
        }
    }

    #[inline]
    pub fn nth_successor_block(&self, block: Block, index: usize) -> Option<Block> {
        let inst = self.terminator(block)?;
        let call = match &self.insts[inst.index()] {
            InstData::Jump { dest } => (index == 0).then_some(*dest),
            InstData::Brif { then_dest, else_dest, .. } => match index {
                0 => Some(*then_dest),
                1 => Some(*else_dest),
                _ => None,
            },
            InstData::Switch { table, .. } => {
                let data = &self.jump_tables[table.index()];
                if index < data.cases.len() {
                    Some(data.cases[index].1)
                } else if index == data.cases.len() {
                    Some(data.default)
                } else {
                    None
                }
            }
            InstData::Invoke { normal, cleanup, .. } => match index {
                0 => Some(*normal),
                1 => Some(*cleanup),
                _ => None,
            },
            _ => None,
        }?;
        Some(self.block_calls[call.index()].block)
    }

    pub fn successor_blocks(&self, block: Block) -> Vec<Block> {
        match self.terminator(block) {
            Some(inst) => self
                .successors(inst)
                .into_iter()
                .map(|call| self.block_calls[call.index()].block)
                .collect(),
            None => Vec::new(),
        }
    }

    pub fn inst_args(&self, inst: Inst) -> Vec<Value> {
        let mut out = Vec::new();
        self.for_each_arg(inst, |value| out.push(value));
        out
    }

    pub fn for_each_arg(&self, inst: Inst, mut f: impl FnMut(Value)) {
        match &self.insts[inst.index()] {
            InstData::Iconst { .. }
            | InstData::Fconst { .. }
            | InstData::StackAddr { .. }
            | InstData::FuncAddr { .. }
            | InstData::DataAddr { .. }
            | InstData::TlsAddr { .. }
            | InstData::Fence { .. }
            | InstData::Unreachable
            | InstData::Trap => {}
            InstData::Unary { arg, .. }
            | InstData::Cast { arg, .. }
            | InstData::Splat { arg, .. }
            | InstData::ExtractLane { arg, .. }
            | InstData::Movemask { arg, .. } => f(*arg),
            InstData::Vector { args, .. }
            | InstData::VectorShift { args, .. }
            | InstData::InsertLane { args, .. }
            | InstData::Shuffle { args, .. } => args.iter().for_each(|value| f(*value)),
            InstData::X86 { args, .. } | InstData::Arm { args, .. } => self.list(*args).iter().for_each(|value| f(*value)),
            InstData::Load { addr, .. } | InstData::AtomicLoad { addr, .. } => f(*addr),
            InstData::Binary { args, .. }
            | InstData::Overflow { args, .. }
            | InstData::Icmp { args, .. }
            | InstData::Fcmp { args, .. }
            | InstData::Store { args, .. }
            | InstData::AtomicStore { args, .. }
            | InstData::AtomicRmw { args, .. } => args.iter().for_each(|value| f(*value)),
            InstData::Select { args }
            | InstData::Memcpy { args }
            | InstData::Memmove { args }
            | InstData::Memset { args }
            | InstData::AtomicCas { args, .. } => args.iter().for_each(|value| f(*value)),
            InstData::Call { args, .. } | InstData::TailCall { args, .. } | InstData::Return { args } => {
                self.list(*args).iter().for_each(|value| f(*value))
            }
            InstData::Invoke { args, normal, cleanup, .. } => {
                self.list(*args).iter().for_each(|value| f(*value));
                self.block_call_args(*normal).iter().for_each(|value| f(*value));
                self.block_call_args(*cleanup).iter().for_each(|value| f(*value));
            }
            InstData::Jump { dest } => self.block_call_args(*dest).iter().for_each(|value| f(*value)),
            InstData::Brif {
                cond,
                then_dest,
                else_dest,
            } => {
                f(*cond);
                self.block_call_args(*then_dest).iter().for_each(|value| f(*value));
                self.block_call_args(*else_dest).iter().for_each(|value| f(*value));
            }
            InstData::Switch { arg, table } => {
                f(*arg);
                let data = &self.jump_tables[table.index()];
                for (_, call) in &data.cases {
                    self.block_call_args(*call).iter().for_each(|value| f(*value));
                }
                self.block_call_args(data.default).iter().for_each(|value| f(*value));
            }
        }
    }

    pub fn map_direct_args(data: &mut InstData, mut f: impl FnMut(Value) -> Value) {
        match data {
            InstData::Unary { arg, .. }
            | InstData::Cast { arg, .. }
            | InstData::Splat { arg, .. }
            | InstData::ExtractLane { arg, .. }
            | InstData::Movemask { arg, .. } => *arg = f(*arg),
            InstData::Vector { args, .. }
            | InstData::VectorShift { args, .. }
            | InstData::InsertLane { args, .. }
            | InstData::Shuffle { args, .. } => args.iter_mut().for_each(|value| *value = f(*value)),
            InstData::Load { addr, .. } | InstData::AtomicLoad { addr, .. } => *addr = f(*addr),
            InstData::Binary { args, .. }
            | InstData::Overflow { args, .. }
            | InstData::Icmp { args, .. }
            | InstData::Fcmp { args, .. }
            | InstData::Store { args, .. }
            | InstData::AtomicStore { args, .. }
            | InstData::AtomicRmw { args, .. } => args.iter_mut().for_each(|value| *value = f(*value)),
            InstData::Select { args }
            | InstData::Memcpy { args }
            | InstData::Memmove { args }
            | InstData::Memset { args }
            | InstData::AtomicCas { args, .. } => args.iter_mut().for_each(|value| *value = f(*value)),
            InstData::Brif { cond, .. } => *cond = f(*cond),
            InstData::Switch { arg, .. } => *arg = f(*arg),
            _ => {}
        }
    }

    pub fn clear(&mut self) {
        self.blocks.clear();
        self.values.clear();
        self.insts.clear();
        self.results.clear();
        self.pool.clear();
        self.block_calls.clear();
        self.jump_tables.clear();
        self.slots.clear();
        self.layout.clear();
        self.shuffles.clear();
    }

    pub fn resolve_aliases(&mut self) {
        let mut scratch = Vec::new();
        self.resolve_aliases_with_scratch(&mut scratch);
    }

    pub fn resolve_aliases_with_scratch(&mut self, resolved: &mut Vec<Value>) {
        let has_alias = self.values.iter().any(|data| matches!(data.def, ValueDef::Alias(_)));
        if !has_alias {
            return;
        }
        resolved.clear();
        resolved.reserve(self.values.len());
        for index in 0..self.values.len() {
            resolved.push(self.resolve(Value::new(index)));
        }
        for value in self.pool.iter_mut() {
            *value = resolved[value.index()];
        }
        for data in self.insts.iter_mut() {
            Body::map_direct_args(data, |value| resolved[value.index()]);
        }
    }

    pub fn callee_of(&self, inst: Inst) -> Option<Callee> {
        match self.insts[inst.index()] {
            InstData::Call { callee, .. } | InstData::TailCall { callee, .. } | InstData::Invoke { callee, .. } => Some(callee),
            _ => None,
        }
    }

    pub fn compact_cfg(&mut self) {
        let mut scratch = CompactCfgScratch::default();
        self.compact_cfg_with_scratch(&mut scratch);
    }

    pub fn compact_cfg_with_scratch(&mut self, scratch: &mut CompactCfgScratch) {
        if self.layout.len() <= 1 {
            return;
        }
        let n = self.blocks.len();
        let entry = self.entry();
        scratch.invoke_target.clear();
        scratch.invoke_target.resize(n, false);
        scratch.has_pred.clear();
        scratch.has_pred.resize(n, false);
        scratch.has_pred[entry.index()] = true;
        scratch.tramp.clear();
        scratch.tramp.resize(n, u32::MAX);
        let mut any_tramp = false;
        for &b in &self.layout {
            let bi = b.index();
            let insts = &self.blocks[bi].insts;
            let Some(&term) = insts.last() else {
                continue;
            };
            match self.insts[term.index()] {
                InstData::Jump { dest } => {
                    let t = self.block_calls[dest.index()].block;
                    scratch.has_pred[t.index()] = true;
                    if b != entry
                        && !self.blocks[bi].catch
                        && self.blocks[bi].params.is_empty()
                        && insts.len() == 1
                        && t != b
                        && t != entry
                        && !self.blocks[t.index()].catch
                    {
                        scratch.tramp[bi] = dest.0;
                        any_tramp = true;
                    }
                }
                InstData::Brif { then_dest, else_dest, .. } => {
                    scratch.has_pred[self.block_calls[then_dest.index()].block.index()] = true;
                    scratch.has_pred[self.block_calls[else_dest.index()].block.index()] = true;
                }
                InstData::Invoke { normal, cleanup, .. } => {
                    let tn = self.block_calls[normal.index()].block.index();
                    let tc = self.block_calls[cleanup.index()].block.index();
                    scratch.invoke_target[tn] = true;
                    scratch.invoke_target[tc] = true;
                    scratch.has_pred[tn] = true;
                    scratch.has_pred[tc] = true;
                }
                InstData::Switch { table, .. } => {
                    let jt = &self.jump_tables[table.index()];
                    scratch.has_pred[self.block_calls[jt.default.index()].block.index()] = true;
                    for &(_, call) in &jt.cases {
                        scratch.has_pred[self.block_calls[call.index()].block.index()] = true;
                    }
                }
                _ => {}
            }
        }
        if any_tramp {
            any_tramp = false;
            for i in 0..n {
                let d = scratch.tramp[i];
                if d != u32::MAX {
                    let ti = self.block_calls[d as usize].block.index();
                    if scratch.invoke_target[i] || scratch.invoke_target[ti] {
                        scratch.tramp[i] = u32::MAX;
                    } else {
                        any_tramp = true;
                    }
                }
            }
        }
        if !any_tramp && self.layout.iter().all(|b| scratch.has_pred[b.index()]) {
            return;
        }
        if any_tramp {
            for i in 0..n {
                let mut cur_call = scratch.tramp[i];
                if cur_call == u32::MAX {
                    continue;
                }
                for _ in 0..16 {
                    let data = self.block_calls[cur_call as usize];
                    if !data.args.is_empty() {
                        break;
                    }
                    let next_call = scratch.tramp[data.block.index()];
                    if next_call == u32::MAX || self.block_calls[next_call as usize].block.0 == i as u32 {
                        break;
                    }
                    cur_call = next_call;
                }
                scratch.tramp[i] = cur_call;
            }
            let rewrite = |block_calls: &mut [BlockCallData], call_id: BlockCall| {
                let old_data = block_calls[call_id.index()];
                if old_data.args.is_empty() {
                    let mapped = scratch.tramp[old_data.block.index()];
                    if mapped != u32::MAX {
                        block_calls[call_id.index()] = block_calls[mapped as usize];
                    }
                }
            };
            for &b in &self.layout {
                let Some(&term) = self.blocks[b.index()].insts.last() else {
                    continue;
                };
                match self.insts[term.index()] {
                    InstData::Jump { dest } => rewrite(&mut self.block_calls, dest),
                    InstData::Brif { then_dest, else_dest, .. } => {
                        rewrite(&mut self.block_calls, then_dest);
                        rewrite(&mut self.block_calls, else_dest);
                    }
                    InstData::Switch { table, .. } => {
                        let def_call = self.jump_tables[table.index()].default;
                        rewrite(&mut self.block_calls, def_call);
                        let cases_len = self.jump_tables[table.index()].cases.len();
                        for ci in 0..cases_len {
                            let call = self.jump_tables[table.index()].cases[ci].1;
                            rewrite(&mut self.block_calls, call);
                        }
                    }
                    _ => {}
                }
            }
        }
        scratch.visited.clear();
        scratch.visited.resize(n, false);
        scratch.stack.clear();
        scratch.visited[entry.index()] = true;
        scratch.stack.push(entry);
        while let Some(b) = scratch.stack.pop() {
            let Some(&term) = self.blocks[b.index()].insts.last() else {
                continue;
            };
            match self.insts[term.index()] {
                InstData::Jump { dest } => {
                    let t = self.block_calls[dest.index()].block;
                    if !scratch.visited[t.index()] {
                        scratch.visited[t.index()] = true;
                        scratch.stack.push(t);
                    }
                }
                InstData::Brif { then_dest, else_dest, .. } => {
                    let t1 = self.block_calls[then_dest.index()].block;
                    if !scratch.visited[t1.index()] {
                        scratch.visited[t1.index()] = true;
                        scratch.stack.push(t1);
                    }
                    let t2 = self.block_calls[else_dest.index()].block;
                    if !scratch.visited[t2.index()] {
                        scratch.visited[t2.index()] = true;
                        scratch.stack.push(t2);
                    }
                }
                InstData::Invoke { normal, cleanup, .. } => {
                    let t1 = self.block_calls[normal.index()].block;
                    if !scratch.visited[t1.index()] {
                        scratch.visited[t1.index()] = true;
                        scratch.stack.push(t1);
                    }
                    let t2 = self.block_calls[cleanup.index()].block;
                    if !scratch.visited[t2.index()] {
                        scratch.visited[t2.index()] = true;
                        scratch.stack.push(t2);
                    }
                }
                InstData::Switch { table, .. } => {
                    let jt = &self.jump_tables[table.index()];
                    let td = self.block_calls[jt.default.index()].block;
                    if !scratch.visited[td.index()] {
                        scratch.visited[td.index()] = true;
                        scratch.stack.push(td);
                    }
                    for &(_, call) in &jt.cases {
                        let tc = self.block_calls[call.index()].block;
                        if !scratch.visited[tc.index()] {
                            scratch.visited[tc.index()] = true;
                            scratch.stack.push(tc);
                        }
                    }
                }
                _ => {}
            }
        }
        let mut any_dead = false;
        for &b in &self.layout {
            if !scratch.visited[b.index()] {
                any_dead = true;
                break;
            }
        }
        if any_dead {
            self.layout.retain(|b| scratch.visited[b.index()]);
            for i in 0..n {
                if !scratch.visited[i] {
                    self.blocks[i].insts.clear();
                    self.blocks[i].params.clear();
                }
            }
        }
    }
}

#[derive(Default)]
pub struct CompactCfgScratch {
    invoke_target: Vec<bool>,
    has_pred: Vec<bool>,
    tramp: Vec<u32>,
    visited: Vec<bool>,
    stack: Vec<Block>,
}
