use anchor_lang::prelude::*;

declare_id!("ReloadSecccccccccccccccccccccccccccccccccc");

#[program]
pub mod reloading_secure {
    use super::*;

    /// ✅ SECURE: Account Reloading Prevention - Single Deserialization
    /// 
    /// This function uses Anchor's Account<'info, T> type which deserializes
    /// the account ONCE and maintains that reference throughout execution.
    /// 
    /// PROTECTION MECHANISMS:
    /// 1. Account<'info, T> deserializes during Accounts trait implementation
    /// 2. Single deserialization happens BEFORE instruction executes
    /// 3. Same reference used throughout - no re-deserialization possible
    /// 4. State consistency guaranteed within instruction scope
    /// 
    /// WHY THIS IS SECURE:
    /// - No TOCTOU vulnerability (check and use same state)
    /// - Anchor manages serialization/deserialization lifecycle
    /// - Compiler enforces single mutable reference
    pub fn process_payment(
        ctx: Context<SecurePayment>,
        amount: u64,
    ) -> Result<()> {
        msg!("✓ Processing payment with single deserialization");
        
        // ✅ PROTECTION: Account<'info, UserAccount> was deserialized ONCE
        // during the Accounts trait implementation, before this instruction runs
        let user_account = &mut ctx.accounts.user_account;
        
        msg!("Balance check: {}", user_account.balance);
        
        // ✅ Validate balance is sufficient
        require!(
            user_account.balance >= amount,
            ErrorCode::InsufficientBalance
        );
        
        msg!("✓ Balance check passed");
        
        // Simulate work that might involve CPI
        // Even if CPI happens, we're using the SAME deserialized instance
        msg!("Doing work with consistent state...");
        
        // ✅ CRITICAL PROTECTION: We're using the SAME user_account reference
        // that we checked above. No re-deserialization means no TOCTOU.
        user_account.balance = user_account.balance
            .checked_sub(amount)
            .ok_or(ErrorCode::ArithmeticOverflow)?;
        
        user_account.last_update = Clock::get()?.unix_timestamp;
        
        msg!("Payment processed securely with consistent state");
        // ✅ Anchor automatically serializes changes back on exit
        
        Ok(())
    }

    /// ✅ SECURE: Pool Swap with State Consistency
    /// 
    /// AMM swap using single deserialization to prevent liquidity manipulation.
    pub fn swap_tokens(
        ctx: Context<SecureSwap>,
        amount_in: u64,
    ) -> Result<()> {
        msg!("✓ Performing secure AMM swap");
        
        // ✅ Pool was deserialized ONCE by Anchor
        let pool = &mut ctx.accounts.pool;
        
        msg!("Pool reserves: token_a = {}, token_b = {}", 
             pool.reserve_a, pool.reserve_b);
        
        // ✅ All checks use the SAME deserialized instance
        require!(
            pool.reserve_a >= amount_in,
            ErrorCode::InsufficientLiquidity
        );
        
        // Calculate swap output using SAME state
        let amount_out = calculate_swap_output(
            amount_in,
            pool.reserve_a,
            pool.reserve_b,
        );
        
        msg!("Calculated swap: {} in -> {} out", amount_in, amount_out);
        
        // Perform operations - any CPI happens here
        msg!("Executing swap operations...");
        
        // ✅ PROTECTION: Still using SAME pool reference
        // State is GUARANTEED to be what we validated above
        pool.reserve_a = pool.reserve_a
            .checked_sub(amount_in)
            .ok_or(ErrorCode::ArithmeticOverflow)?;
        
        pool.reserve_b = pool.reserve_b
            .checked_add(amount_out)
            .ok_or(ErrorCode::ArithmeticOverflow)?;
        
        pool.last_swap = Clock::get()?.unix_timestamp;
        
        msg!("Swap completed securely");
        Ok(())
    }

    /// ✅ SECURE: Withdrawal with Guaranteed State Consistency
    pub fn withdraw_from_vault(
        ctx: Context<SecureWithdraw>,
        amount: u64,
    ) -> Result<()> {
        msg!("✓ Processing secure withdrawal");
        
        // ✅ Vault deserialized once by Anchor
        let vault = &mut ctx.accounts.vault;
        
        // ✅ All validation uses same state
        require!(
            vault.balance >= amount,
            ErrorCode::InsufficientBalance
        );
        
        require_keys_eq!(
            vault.owner,
            ctx.accounts.authority.key(),
            ErrorCode::Unauthorized
        );
        
        msg!("✓ Withdrawal authorized");
        
        // Any preparation work happens here
        msg!("Preparing transfer...");
        
        // ✅ Deduction uses SAME validated state
        vault.balance = vault.balance
            .checked_sub(amount)
            .ok_or(ErrorCode::ArithmeticOverflow)?;
        
        vault.last_withdrawal = Clock::get()?.unix_timestamp;
        
        msg!("Withdrawal processed securely");
        Ok(())
    }

    /// ✅ SECURE: Explicit Reload Pattern (Advanced)
    /// 
    /// This shows how to SAFELY reload account state when you explicitly
    /// need to re-check after state-changing operations.
    pub fn complex_operation_with_reload(
        ctx: Context<SecureReload>,
    ) -> Result<()> {
        msg!("✓ Performing operation with safe reload pattern");
        
        let account = &mut ctx.accounts.user_account;
        
        // ✅ Store initial state for comparison
        let initial_balance = account.balance;
        let initial_version = account.version;
        
        msg!("Initial state: balance = {}, version = {}", 
             initial_balance, initial_version);
        
        // Perform some state-changing operation (like CPI)
        msg!("Performing state-changing operation...");
        // ... CPI or other operations ...
        
        // ✅ SAFE RELOAD: Use Anchor's reload() method
        account.reload()?;
        
        // ✅ CRITICAL: Validate state hasn't changed unexpectedly
        require_eq!(
            account.version,
            initial_version,
            ErrorCode::StateChanged
        );
        
        msg!("✓ State verified unchanged after reload");
        
        // Now safe to proceed with the reloaded state
        account.balance = account.balance
            .checked_add(100)
            .ok_or(ErrorCode::ArithmeticOverflow)?;
        
        account.version += 1;
        
        Ok(())
    }

    /// ✅ SECURE: Version-Controlled State Updates
    /// 
    /// Uses version numbers to detect and prevent unexpected state changes.
    pub fn versioned_update(
        ctx: Context<SecureVersioned>,
        amount: u64,
        expected_version: u64,
    ) -> Result<()> {
        msg!("✓ Performing versioned update");
        
        let account = &mut ctx.accounts.user_account;
        
        // ✅ PROTECTION: Verify version matches expected
        require_eq!(
            account.version,
            expected_version,
            ErrorCode::VersionMismatch
        );
        
        msg!("✓ Version verified: {}", account.version);
        
        // Perform update
        account.balance = account.balance
            .checked_add(amount)
            .ok_or(ErrorCode::ArithmeticOverflow)?;
        
        // ✅ Increment version to track changes
        account.version = account.version
            .checked_add(1)
            .ok_or(ErrorCode::ArithmeticOverflow)?;
        
        account.last_update = Clock::get()?.unix_timestamp;
        
        msg!("Update completed, new version: {}", account.version);
        Ok(())
    }
}

#[derive(Accounts)]
pub struct SecurePayment<'info> {
    /// ✅ CRITICAL PROTECTION: Account<'info, UserAccount> type
    /// 
    /// This provides:
    /// - Single deserialization during Accounts trait implementation
    /// - Automatic validation of account discriminator
    /// - Type-safe access to account data
    /// - Guaranteed state consistency within instruction
    /// - Automatic serialization on exit
    #[account(mut)]
    pub user_account: Account<'info, UserAccount>,
    
    pub authority: Signer<'info>,
}

#[derive(Accounts)]
pub struct SecureSwap<'info> {
    /// ✅ Account type ensures single deserialization
    #[account(mut)]
    pub pool: Account<'info, Pool>,
    
    pub user: Signer<'info>,
    
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct SecureWithdraw<'info> {
    /// ✅ Type-safe vault account
    #[account(mut)]
    pub vault: Account<'info, Vault>,
    
    pub authority: Signer<'info>,
}

#[derive(Accounts)]
pub struct SecureReload<'info> {
    /// ✅ Supports safe reload() method
    #[account(mut)]
    pub user_account: Account<'info, UserAccount>,
    
    pub authority: Signer<'info>,
}

#[derive(Accounts)]
pub struct SecureVersioned<'info> {
    /// ✅ Version-tracked account
    #[account(mut)]
    pub user_account: Account<'info, UserAccount>,
    
    pub authority: Signer<'info>,
}

// Account structures with Anchor attributes
#[account]
pub struct UserAccount {
    pub owner: Pubkey,       // 32 bytes
    pub balance: u64,        // 8 bytes
    pub last_update: i64,    // 8 bytes
    pub version: u64,        // 8 bytes - for version tracking
}

#[account]
pub struct Pool {
    pub authority: Pubkey,      // 32 bytes
    pub reserve_a: u64,         // 8 bytes
    pub reserve_b: u64,         // 8 bytes
    pub fee_numerator: u64,     // 8 bytes
    pub fee_denominator: u64,   // 8 bytes
    pub last_swap: i64,         // 8 bytes
}

#[account]
pub struct Vault {
    pub owner: Pubkey,          // 32 bytes
    pub balance: u64,           // 8 bytes
    pub created_at: i64,        // 8 bytes
    pub last_withdrawal: i64,   // 8 bytes
}

// Helper function for AMM calculation
fn calculate_swap_output(
    amount_in: u64,
    reserve_in: u64,
    reserve_out: u64,
) -> u64 {
    // Constant product formula with safety checks
    let numerator = (reserve_out as u128)
        .checked_mul(amount_in as u128)
        .unwrap_or(0);
    let denominator = (reserve_in as u128)
        .checked_add(amount_in as u128)
        .unwrap_or(1);
    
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
    
    #[msg("Account state changed unexpectedly")]
    StateChanged,
    
    #[msg("Version mismatch: account was modified")]
    VersionMismatch,
}

// ═══════════════════════════════════════════════════════════════════════════
// EDUCATIONAL NOTES: HOW THE PROTECTION WORKS
// ═══════════════════════════════════════════════════════════════════════════
//
// ANCHOR'S ACCOUNT TYPE PROTECTION:
//
// When you use Account<'info, T>:
//
// 1. DESERIALIZATION HAPPENS ONCE:
//    - During Accounts trait implementation (before instruction)
//    - Anchor calls: Account::try_from(&account_info)
//    - Data is deserialized into T structure
//    - Reference is stored in Account<'info, T> wrapper
//
// 2. REFERENCE IS MAINTAINED:
//    - Throughout instruction execution
//    - No re-deserialization occurs
//    - Same memory location accessed
//    - State consistency guaranteed
//
// 3. SERIALIZATION ON EXIT:
//    - If account is mut, Anchor serializes changes back
//    - Happens automatically in Drop implementation
//    - Ensures changes are persisted
//
// LIFECYCLE DIAGRAM:
//
// Transaction Start
//    ↓
// Accounts Trait Implementation
//    ├─→ Account::try_from() called
//    ├─→ Deserialization happens ONCE
//    ├─→ Discriminator checked
//    └─→ Account<'info, T> created
//    ↓
// Your Instruction Executes
//    ├─→ Uses SAME Account<'info, T> reference
//    ├─→ No re-deserialization possible
//    ├─→ State guaranteed consistent
//    └─→ Modifications to same instance
//    ↓
// Instruction Exit
//    ├─→ Drop trait implementation
//    ├─→ If mut: serialize changes back
//    └─→ Account updated atomically
//    ↓
// Transaction End
//
// WHY THIS PREVENTS TOCTOU:
//
// 1. Single Source of Truth:
//    - One deserialized instance
//    - All reads/writes use same instance
//    - No opportunity for state divergence
//
// 2. Rust Borrow Checker:
//    - Enforces single mutable reference
//    - Prevents multiple deserializations
//    - Compile-time safety
//
// 3. Atomic Updates:
//    - Changes applied to single instance
//    - Serialized back atomically
//    - No partial state updates
//
// COMPARISON: VULNERABLE VS SECURE
//
// Vulnerable (AccountInfo + manual deserialization):
//    T0: let data = account.try_borrow_data()
//    T1: let acct = deserialize(data)  // First deserialization
//    T2: check(acct.balance >= 100)
//    T3: drop(data)
//    T4: // State can change here! ⚠️
//    T5: let data = account.try_borrow_data()
//    T6: let acct = deserialize(data)  // Second deserialization - DIFFERENT!
//    T7: acct.balance -= 100  // Using potentially different state!
//
// Secure (Account<'info, T>):
//    T0: Account<'info, T> created by Anchor (one deserialization)
//    T1: check(account.balance >= 100)  // Same instance
//    T2: // Any CPI or work here
//    T3: account.balance -= 100  // SAME instance as checked!
//    T4: Anchor serializes on exit
//
// WHEN TO USE RELOAD():
//
// Use reload() ONLY when:
// 1. You explicitly want to see state changes from CPI
// 2. You validate state is in expected condition after reload
// 3. You use version numbers to detect unexpected changes
//
// Example:
//    let version = account.version;
//    // ... CPI that might modify account ...
//    account.reload()?;
//    require_eq!(account.version, version, ...);  // Detect changes
//
// BEST PRACTICES:
//
// 1. ALWAYS use Account<'info, T> instead of AccountInfo
//    ✓ Type safety
//    ✓ Single deserialization
//    ✓ Automatic validation
//
// 2. If you MUST use AccountInfo:
//    ✓ Deserialize once, store in variable
//    ✓ Use that variable throughout
//    ✓ Never deserialize same account twice
//
// 3. For complex scenarios:
//    ✓ Use version numbers
//    ✓ Explicit reload() with validation
//    ✓ Document why reloading is necessary
//
// 4. Code review checklist:
//    ✓ No multiple try_from_slice() on same account
//    ✓ No AccountInfo where Account<'info, T> could work
//    ✓ reload() calls have validation immediately after
//
// TESTING STRATEGIES:
//
// 1. Unit Test: Try to modify account between operations
// 2. Integration Test: Use CPI to change state
// 3. Fuzz Test: Random state modifications
// 4. Audit: Check for AccountInfo usage patterns
//
// PERFORMANCE CONSIDERATIONS:
//
// Q: Is Account<'info, T> slower than AccountInfo?
// A: Minimal difference. Deserialization happens once either way.
//
// Q: What about large accounts?
// A: Deserialization cost is same. Account<'info, T> might be slightly
//    faster since it deserializes once instead of multiple times.
//
// Q: Memory usage?
// A: Account<'info, T> holds deserialized data in memory, but you'd
//    deserialize it anyway. No significant difference.
//
// REMEMBER:
// Account<'info, T> is not just a convenience - it's a SECURITY FEATURE.
// It prevents entire classes of vulnerabilities by enforcing single
// deserialization through Rust's type system and Anchor's lifecycle.
