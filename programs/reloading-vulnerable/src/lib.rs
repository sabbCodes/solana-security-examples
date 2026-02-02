use anchor_lang::prelude::*;
use anchor_lang::solana_program::program::invoke;

declare_id!("ReloadVu1nerrrrrrrrrrrrrrrrrrrrrrrrrrrrrr");

#[program]
pub mod reloading_vulnerable {
    use super::*;

    /// ❌ VULNERABLE: Account Reloading - Time-of-Check to Time-of-Use (TOCTOU)
    /// 
    /// This function deserializes the same account MULTIPLE TIMES, creating a race
    /// condition where the account state can change between checks and usage.
    /// 
    /// ATTACK SCENARIO:
    /// 1. User account has balance = 100
    /// 2. First deserialization checks: balance >= 100 ✓ PASS
    /// 3. Attacker triggers CPI that modifies balance to 50
    /// 4. Second deserialization sees: balance = 50
    /// 5. Program deducts 100 from 50 → UNDERFLOW or invalid state!
    /// 
    /// REAL-WORLD IMPACT: AMM protocols exploited via liquidity pool manipulation
    pub fn process_payment(
        ctx: Context<VulnerablePayment>,
        amount: u64,
    ) -> Result<()> {
        msg!("⚠️ DANGER: Processing payment with multiple deserializations");
        
        // ❌ FIRST DESERIALIZATION: Check the balance
        let account_data = ctx.accounts.user_account.try_borrow_data()?;
        let mut account = UserAccount::try_from_slice(&account_data)?;
        
        msg!("First check: balance = {}", account.balance);
        require!(
            account.balance >= amount,
            ErrorCode::InsufficientBalance
        );
        drop(account_data); // Release borrow
        
        msg!("✓ Balance check passed");
        
        // ⚠️ VULNERABILITY WINDOW: Between these two points, the account
        // state can change via:
        // - Cross-Program Invocation (CPI)
        // - Re-entrancy attack
        // - Concurrent transaction (rare but possible)
        
        // Simulating some work that might involve CPI
        // In real attacks, this is where the state manipulation happens
        msg!("Doing some work... (attack window open)");
        
        // ❌ SECOND DESERIALIZATION: Use the balance
        // This is the CRITICAL VULNERABILITY - we're deserializing AGAIN
        let account_data = ctx.accounts.user_account.try_borrow_mut_data()?;
        let mut account = UserAccount::try_from_slice(&account_data)?;
        
        msg!("Second read: balance = {}", account.balance);
        
        // ⚠️ PROBLEM: account.balance might be DIFFERENT now!
        // If it changed between first and second deserialization, we have invalid state
        account.balance = account.balance.checked_sub(amount)
            .ok_or(ErrorCode::ArithmeticOverflow)?;
        
        // Serialize the modified account back
        account.try_serialize(&mut &mut account_data[..])?;
        
        msg!("Payment processed (but state might be inconsistent!)");
        Ok(())
    }

    /// ❌ VULNERABLE: Pool Swap with Multiple Deserializations
    /// 
    /// This is a realistic example from AMM (Automated Market Maker) protocols.
    /// Multiple deserializations allow liquidity manipulation attacks.
    pub fn swap_tokens(
        ctx: Context<VulnerableSwap>,
        amount_in: u64,
    ) -> Result<()> {
        msg!("⚠️ DANGER: AMM swap with reloading vulnerability");
        
        // ❌ FIRST DESERIALIZATION: Check pool reserves
        let pool_data = ctx.accounts.pool.try_borrow_data()?;
        let pool = Pool::try_from_slice(&pool_data)?;
        
        msg!("Pool reserves: token_a = {}, token_b = {}", 
             pool.reserve_a, pool.reserve_b);
        
        // Validate there's enough liquidity
        require!(
            pool.reserve_a >= amount_in,
            ErrorCode::InsufficientLiquidity
        );
        
        // Calculate output amount based on constant product formula
        let amount_out = calculate_swap_output(
            amount_in,
            pool.reserve_a,
            pool.reserve_b,
        );
        
        drop(pool_data);
        
        msg!("Calculated swap: {} in -> {} out", amount_in, amount_out);
        
        // ⚠️ ATTACK WINDOW: Attacker can drain pool reserves here via CPI
        // For example, attacker could:
        // 1. Call another program that interacts with this pool
        // 2. Drain liquidity through flash loan
        // 3. Manipulate reserves before we deduct
        
        msg!("Performing swap operations... (vulnerable window)");
        
        // ❌ SECOND DESERIALIZATION: Update pool reserves
        let pool_data = ctx.accounts.pool.try_borrow_mut_data()?;
        let mut pool = Pool::try_from_slice(&pool_data)?;
        
        msg!("Pool reserves NOW: token_a = {}, token_b = {}", 
             pool.reserve_a, pool.reserve_b);
        
        // ⚠️ CRITICAL: These values might be COMPLETELY DIFFERENT from first check!
        // If reserves were drained, this subtraction could underflow or leave pool in invalid state
        pool.reserve_a = pool.reserve_a.checked_sub(amount_in)
            .ok_or(ErrorCode::ArithmeticOverflow)?;
        pool.reserve_b = pool.reserve_b.checked_add(amount_out)
            .ok_or(ErrorCode::ArithmeticOverflow)?;
        
        pool.try_serialize(&mut &mut pool_data[..])?;
        
        msg!("Swap completed (state might be inconsistent!)");
        Ok(())
    }

    /// ❌ VULNERABLE: Withdrawal with State Reloading
    /// 
    /// Shows how even "safe-looking" withdrawal logic can be vulnerable
    /// when account state is checked and used at different times.
    pub fn withdraw_from_vault(
        ctx: Context<VulnerableWithdraw>,
        amount: u64,
    ) -> Result<()> {
        msg!("⚠️ Processing withdrawal with reload vulnerability");
        
        // ❌ FIRST CHECK: Verify vault has enough balance
        let vault_data = ctx.accounts.vault.try_borrow_data()?;
        let vault = Vault::try_from_slice(&vault_data)?;
        
        require!(
            vault.balance >= amount,
            ErrorCode::InsufficientBalance
        );
        
        require_keys_eq!(
            vault.owner,
            ctx.accounts.authority.key(),
            ErrorCode::Unauthorized
        );
        
        drop(vault_data);
        
        msg!("✓ Withdrawal authorized, balance sufficient");
        
        // ⚠️ VULNERABILITY: State can change here
        // Attacker might trigger re-entrancy or CPI to modify vault.balance
        
        msg!("Preparing transfer... (attack window)");
        
        // ❌ SECOND DESERIALIZATION: Actually perform withdrawal
        let vault_data = ctx.accounts.vault.try_borrow_mut_data()?;
        let mut vault = Vault::try_from_slice(&vault_data)?;
        
        // State might have changed! Balance could be different now
        vault.balance = vault.balance.checked_sub(amount)
            .ok_or(ErrorCode::ArithmeticOverflow)?;
        
        vault.try_serialize(&mut &mut vault_data[..])?;
        
        msg!("Withdrawal processed");
        Ok(())
    }
}

#[derive(Accounts)]
pub struct VulnerablePayment<'info> {
    /// CHECK: ❌ Using AccountInfo instead of Account<'info, T>
    /// This forces manual deserialization, which opens TOCTOU vulnerability
    #[account(mut)]
    pub user_account: AccountInfo<'info>,
    
    pub authority: Signer<'info>,
}

#[derive(Accounts)]
pub struct VulnerableSwap<'info> {
    /// CHECK: ❌ Manual deserialization required = multiple deserializations possible
    #[account(mut)]
    pub pool: AccountInfo<'info>,
    
    pub user: Signer<'info>,
    
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct VulnerableWithdraw<'info> {
    /// CHECK: ❌ AccountInfo allows multiple deserializations
    #[account(mut)]
    pub vault: AccountInfo<'info>,
    
    pub authority: Signer<'info>,
}

// Account structures
#[derive(AnchorSerialize, AnchorDeserialize, Clone)]
pub struct UserAccount {
    pub owner: Pubkey,
    pub balance: u64,
    pub last_update: i64,
}

#[derive(AnchorSerialize, AnchorDeserialize, Clone)]
pub struct Pool {
    pub authority: Pubkey,
    pub reserve_a: u64,
    pub reserve_b: u64,
    pub fee_numerator: u64,
    pub fee_denominator: u64,
}

#[derive(AnchorSerialize, AnchorDeserialize, Clone)]
pub struct Vault {
    pub owner: Pubkey,
    pub balance: u64,
    pub created_at: i64,
}

// Helper function for AMM calculation
fn calculate_swap_output(
    amount_in: u64,
    reserve_in: u64,
    reserve_out: u64,
) -> u64 {
    // Simplified constant product formula: x * y = k
    // output = (reserve_out * amount_in) / (reserve_in + amount_in)
    let numerator = (reserve_out as u128)
        .checked_mul(amount_in as u128)
        .unwrap();
    let denominator = (reserve_in as u128)
        .checked_add(amount_in as u128)
        .unwrap();
    
    (numerator / denominator) as u64
}

#[error_code]
pub enum ErrorCode {
    #[msg("Insufficient balance for operation")]
    InsufficientBalance,
    
    #[msg("Insufficient liquidity in pool")]
    InsufficientLiquidity,
    
    #[msg("Unauthorized: caller is not the authority")]
    Unauthorized,
    
    #[msg("Arithmetic overflow or underflow")]
    ArithmeticOverflow,
}

// ═══════════════════════════════════════════════════════════════════════════
// EDUCATIONAL NOTES: UNDERSTANDING ACCOUNT RELOADING VULNERABILITIES
// ═══════════════════════════════════════════════════════════════════════════
//
// WHAT IS THE VULNERABILITY?
//
// Time-of-Check to Time-of-Use (TOCTOU) occurs when:
// 1. Program checks account state at time T0
// 2. State changes between T0 and T1 (via CPI, re-entrancy, etc.)
// 3. Program uses account state at time T1 without re-checking
// 4. Program logic assumes state is still the same as T0 (WRONG!)
//
// WHY DOES THIS HAPPEN IN SOLANA?
//
// Solana accounts are BORROWED MUTABLE REFERENCES:
// - Each .try_borrow_data() returns CURRENT state at that moment
// - If account is modified (via CPI), next borrow sees DIFFERENT data
// - Rust's borrow checker prevents SIMULTANEOUS borrows
// - But it CANNOT prevent SEQUENTIAL borrows seeing different state
//
// ATTACK MECHANICS:
//
// Example: AMM Pool Manipulation
// 
// T0: Attacker calls swap(1000 tokens)
// T1: Program deserializes pool: reserves = (10000, 10000)
// T2: Program validates: 10000 >= 1000 ✓ PASS
// T3: Attacker triggers CPI to drain pool: reserves -> (100, 10000)
// T4: Program deserializes AGAIN: reserves = (100, 10000)
// T5: Program performs: 100 - 1000 = UNDERFLOW!
//
// HOW TO EXPLOIT:
//
// 1. FLASH LOAN ATTACK:
//    - Borrow large amount from lending protocol
//    - Manipulate pool state during vulnerable window
//    - Return loan with profit
//
// 2. RE-ENTRANCY:
//    - Program A calls Program B via CPI
//    - Program B calls back into Program A
//    - First deserialization state != second deserialization state
//
// 3. CONCURRENT TRANSACTIONS (rare):
//    - Solana scheduler might interleave transactions
//    - If both touch same account, state can change
//
// REAL-WORLD IMPACT:
//
// - AMM Protocols: Liquidity drained via reserve manipulation
// - Lending Protocols: Collateral ratio checks bypassed
// - Staking Protocols: Reward calculations manipulated
// - Vaults: Balance checks bypassed for unauthorized withdrawals
//
// WHY DEVELOPERS MISS THIS:
//
// Common misconceptions:
// ✗ "Rust's borrow checker prevents this" - Only prevents SIMULTANEOUS borrows
// ✗ "Account state is atomic" - Only within single borrow, not across borrows
// ✗ "Solana guarantees consistency" - Only transaction-level, not instruction-level
// ✗ "My program doesn't use CPI" - Attacker's program might CPI to yours
//
// COMPARISON TO OTHER LANGUAGES:
//
// - Solidity: Storage is atomic within transaction
// - Move: Resources cannot be copied/duplicated
// - Rust (non-Solana): Borrow checker is sufficient
// - Solana Rust: Borrow checker + runtime behavior = complex interaction
//
// THE FIX (see secure version):
//
// 1. Use Anchor's Account<'info, T> type
//    - Deserializes ONCE during Accounts trait implementation
//    - Maintains single reference throughout instruction
//    - No re-deserialization possible
//
// 2. If manual deserialization needed:
//    - Deserialize once, store in variable
//    - Use that variable throughout instruction
//    - Never deserialize same account twice
//
// 3. If state MUST change (rare):
//    - Use account.reload() explicitly
//    - Immediately validate state hasn't changed unexpectedly
//    - Use version numbers to detect changes
//
// DETECTION IN CODE REVIEW:
//
// Look for:
// - Multiple .try_borrow_data() calls on same account ⚠️
// - Manual deserialization with try_from_slice() ⚠️
// - AccountInfo instead of Account<'info, T> ⚠️
// - Validation in one place, usage in another ⚠️
// - Long instruction bodies with complex logic ⚠️
//
// TESTING STRATEGY:
//
// 1. Create test that modifies account between checks
// 2. Verify vulnerable version fails/has inconsistent state
// 3. Verify secure version maintains consistency
// 4. Test with concurrent operations
// 5. Test with re-entrancy scenarios
//
// REMEMBER:
// In Solana, account state is NOT guaranteed consistent across multiple reads.
// Always deserialize once and maintain that reference, or explicitly handle
// state changes with reload() and validation.
