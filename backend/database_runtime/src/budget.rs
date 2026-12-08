#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Budget(u16);

impl Budget {
    #[must_use]
    pub const fn of(transactions: u16) -> Self {
        Self(transactions)
    }

    #[must_use]
    pub const fn transactions(self) -> u16 {
        self.0
    }
}

#[cfg(feature = "testing")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Budgeting {
    Required,
    WhenScoped,
}

#[must_use = "a transaction spends its budget before opening"]
pub(crate) struct Spent(());

struct Spending {
    budget: Budget,
    spent: std::cell::Cell<u16>,
}

tokio::task_local! {
    static SPENDING: Spending;
}

pub async fn within<F: Future>(budget: Budget, future: F) -> F::Output {
    let nested = SPENDING.try_with(|spending| spending.budget);
    assert!(nested.is_err(), "a budget of {budget:?} is spent inside another: {nested:?}");
    let transactions_max = budget.transactions();
    SPENDING
        .scope(Spending { budget, spent: std::cell::Cell::new(0) }, async move {
            let output = future.await;
            let transactions_spent = SPENDING.with(|spending| spending.spent.get());
            assert!(
                transactions_spent <= transactions_max,
                "spent {transactions_spent} of a budget of {transactions_max}"
            );
            output
        })
        .await
}

fn spend_in_scope() -> bool {
    SPENDING
        .try_with(|spending| {
            let transactions_spent = spending.spent.get();
            let transactions_max = spending.budget.transactions();
            assert!(
                transactions_spent < transactions_max,
                "transaction {} of a budget of {transactions_max}",
                u32::from(transactions_spent) + 1
            );
            spending.spent.set(transactions_spent + 1);
        })
        .is_ok()
}

pub(crate) fn spend(#[cfg(feature = "testing")] budgeting: Budgeting) -> Spent {
    if spend_in_scope() {
        return Spent(());
    }
    #[cfg(feature = "testing")]
    if budgeting == Budgeting::WhenScoped {
        return Spent(());
    }
    unreachable!("a transaction opened outside a budget")
}
