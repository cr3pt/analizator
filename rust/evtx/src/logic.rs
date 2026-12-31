//! Compile postfix Sigma conditions to an acyclic short-circuit program.
//! Slots 0 and 1 return false and true. Each other slot tests one selection
//! and jumps to a smaller slot, so evaluation never needs a recursion stack.
use pyo3::{exceptions::PyValueError, prelude::*, types::PyTuple};

#[pyclass(frozen)]
struct Condition {
    steps: Vec<(usize, usize, usize)>,
}

#[pymethods]
impl Condition {
    #[new]
    fn new(tokens: Vec<(u8, usize)>) -> PyResult<Self> {
        let invalid = || PyValueError::new_err("invalid Sigma condition program");
        let mut depth = 0;
        for &(op, n) in &tokens {
            match op {
                0 => depth += 1,
                1 if n == 1 && depth > 0 => (),
                2 | 3 if n > 0 && n <= depth => depth -= n - 1,
                _ => return Err(invalid()),
            }
        }
        if depth != 1 {
            return Err(invalid());
        }
        // Rightmost operands are compiled first. Earlier siblings can then
        // continue at their entry point when the result isn't known yet.
        let mut pending = vec![(1, 0, 0, false)];
        let mut steps = Vec::new();
        for (op, n) in tokens.into_iter().rev() {
            let (yes, no, earlier, and) = pending.pop().ok_or_else(invalid)?;
            if earlier > 0 {
                pending.push((yes, no, earlier - 1, and));
            }
            match op {
                0 => steps.push((n, yes, no)),
                1 => pending.push((no, yes, 0, false)),
                _ => pending.push((yes, no, n - 1, op == 2)),
            }
            if op == 0 {
                if let Some((yes, no, _, and)) = pending.last_mut() {
                    if *and {
                        *yes = steps.len() + 1;
                    } else {
                        *no = steps.len() + 1;
                    }
                }
            }
        }
        if !pending.is_empty() {
            return Err(invalid());
        }
        Ok(Self { steps })
    }

    fn evaluate(&self, tests: &Bound<'_, PyTuple>, event: &Bound<'_, PyAny>) -> PyResult<bool> {
        let mut pc = self.steps.len() + 1;
        while pc > 1 {
            let (test, yes, no) = self.steps[pc - 2];
            let hit = tests.get_item(test)?.call1((event,))?.is_truthy()?;
            pc = if hit { yes } else { no };
        }
        Ok(pc == 1)
    }
}

pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<Condition>()?;
    Ok(())
}
