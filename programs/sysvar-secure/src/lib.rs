use anchor_lang::prelude::*;
use anchor_lang::solana_program::sysvar;

declare_id!("SysvarSecccccccccccccccccccccccccccccccccc");

#[program]
pub mod sysvar_secure {
    use super::*;

    /// ✅ SECURE: Time-Locked Withdrawal with Validated Clock
    /// 
    /// This function properly validates the Clock sysvar address before using it,
    /// or better yet, uses Clock::get() to bypass user input entirely.
    /// 
    /// PROTECTION MECHANISMS:
    /// 1. Validates clock account address matches sysvar::clock::ID
    /// 2. Only then deserializes and uses the clock data
    /// 3. Attacker cannot provide fake clock
    /// 
    /// WHY THIS IS SECURE:
    /// - Address validation ensures we're reading the REAL Clock sysvar
    /// - No possibility of fake timestamp manipulation
    /// - Time-lock guarantee is actually enforced
    pub fn time_locked_withdrawal(
        ctx: Context<SecureWithdrawal>,
        amount: u64,
    ) -> Result<()> {
        msg!("✓ Processing withdrawal with validated clock");
        
        // ✅ PROTECTION: Validate clock address BEFORE using it
        require_keys_eq!(
            ctx.accounts.clock.key(),
            sysvar::clock::ID,
            ErrorCode::InvalidSysvar
        );
        
        msg!("✓ Clock sysvar address validated");
        
        // Now safe to deserialize - we know it's the real Clock
        let clock = Clock::from_account_info(&ctx.accounts.clock)?;
        
        msg!("Validated timestamp: {}", clock.unix_timestamp);
        msg!("✓ This is the REAL blockchain time");
        
        let vault = &mut ctx.accounts.vault;
        
        // Check if unlock time has passed using REAL clock
        require!(
            clock.unix_timestamp >= vault.unlock_time,
            ErrorCode::StillLocked
        );
        
        msg!("✓ Time lock verification passed with real time");
        
        vault.balance = vault.balance
            .checked_sub(amount)
            .ok_or(ErrorCode::InsufficientBalance)?;
        
        msg!("Withdrawal processed securely");
        Ok(())
    }

    /// ✅ SECURE: Using Clock::get() - Best Practice
    /// 
    /// Instead of accepting Clock from user, directly load it from runtime.
    /// This is the SAFEST approach - no user input involved at all.
    pub fn time_locked_withdrawal_v2(
        ctx: Context<SecureWithdrawalV2>,
        amount: u64,
    ) -> Result<()> {
        msg!("✓ Processing withdrawal using Clock::get()");
        
        // ✅ BEST PRACTICE: Use Clock::get() - no user input!
        // This loads the Clock sysvar directly from the runtime
        let clock = Clock::get()?;
        
        msg!("Current timestamp: {}", clock.unix_timestamp);
        msg!("✓ Loaded directly from runtime - cannot be faked");
        
        let vault = &mut ctx.accounts.vault;
        
        require!(
            clock.unix_timestamp >= vault.unlock_time,
            ErrorCode::StillLocked
        );
        
        msg!("✓ Time lock enforced with real blockchain time");
        
        vault.balance = vault.balance
            .checked_sub(amount)
            .ok_or(ErrorCode::InsufficientBalance)?;
        
        msg!("Secure withdrawal completed");
        Ok(())
    }

    /// ✅ SECURE: Rent Calculation with Validation
    pub fn calculate_rent_exempt(
        ctx: Context<SecureRent>,
        data_size: usize,
    ) -> Result<()> {
        msg!("✓ Calculating rent with validated Rent sysvar");
        
        // ✅ PROTECTION: Validate Rent sysvar address
        require_keys_eq!(
            ctx.accounts.rent.key(),
            sysvar::rent::ID,
            ErrorCode::InvalidSysvar
        );
        
        msg!("✓ Rent sysvar validated");
        
        let rent = Rent::from_account_info(&ctx.accounts.rent)?;
        
        let min_balance = rent.minimum_balance(data_size);
        
        msg!("Real rent exemption threshold: {}", min_balance);
        msg!("✓ Using actual network rent parameters");
        
        // Business logic now uses REAL rent values
        // Accounts will have proper rent exemption
        
        Ok(())
    }

    /// ✅ SECURE: Rent Calculation with get() - Best Practice
    pub fn calculate_rent_exempt_v2(
        _ctx: Context<SecureRentV2>,
        data_size: usize,
    ) -> Result<()> {
        msg!("✓ Calculating rent using Rent::get()");
        
        // ✅ BEST PRACTICE: Direct syscall to get Rent
        let rent = Rent::get()?;
        
        let min_balance = rent.minimum_balance(data_size);
        
        msg!("Rent exemption for {} bytes: {} lamports", data_size, min_balance);
        msg!("✓ Guaranteed real network parameters");
        
        Ok(())
    }

    /// ✅ SECURE: Slot-Based Logic with Validation
    pub fn slot_based_reward(
        ctx: Context<SecureSlot>,
    ) -> Result<()> {
        msg!("✓ Calculating rewards with validated slot");
        
        // ✅ Option 1: Validate clock address
        require_keys_eq!(
            ctx.accounts.clock.key(),
            sysvar::clock::ID,
            ErrorCode::InvalidSysvar
        );
        
        let clock = Clock::from_account_info(&ctx.accounts.clock)?;
        
        msg!("Validated slot: {}", clock.slot);
        
        // Slot-based logic now uses REAL slot number
        let reward_multiplier = if clock.slot % 10 == 0 {
            2
        } else {
            1
        };
        
        msg!("Reward multiplier: {}x (based on real slot)", reward_multiplier);
        msg!("✓ No manipulation possible");
        
        Ok(())
    }

    /// ✅ SECURE: Epoch-Based Rewards with get()
    pub fn calculate_staking_reward(
        ctx: Context<SecureEpoch>,
    ) -> Result<()> {
        msg!("✓ Calculating staking rewards with real epoch");
        
        // ✅ BEST PRACTICE: Use Clock::get()
        let clock = Clock::get()?;
        
        let stake = &mut ctx.accounts.stake_account;
        
        msg!("Current epoch: {}", clock.epoch);
        msg!("Stake started at epoch: {}", stake.start_epoch);
        
        // Calculate rewards using REAL epoch
        let epochs_staked = clock.epoch
            .checked_sub(stake.start_epoch)
            .ok_or(ErrorCode::InvalidEpoch)?;
        
        msg!("Actual epochs staked: {}", epochs_staked);
        
        let reward = stake.amount
            .checked_mul(epochs_staked)
            .and_then(|r| r.checked_div(100))
            .ok_or(ErrorCode::ArithmeticOverflow)?;
        
        msg!("Fair reward calculated: {}", reward);
        msg!("✓ Based on real time staked");
        
        Ok(())
    }

    /// ✅ SECURE: Using Anchor's Sysvar Type
    /// 
    /// Anchor provides Sysvar<'info, T> type that automatically validates!
    pub fn withdrawal_with_anchor_sysvar(
        ctx: Context<SecureAnchorSysvar>,
        amount: u64,
    ) -> Result<()> {
        msg!("✓ Using Anchor's Sysvar type for automatic validation");
        
        // ✅ Anchor's Sysvar<'info, Clock> automatically:
        // 1. Validates the account address matches sysvar::clock::ID
        // 2. Deserializes the Clock data
        // 3. Provides type-safe access
        let clock = &ctx.accounts.clock;
        
        msg!("Timestamp (auto-validated): {}", clock.unix_timestamp);
        
        let vault = &mut ctx.accounts.vault;
        
        require!(
            clock.unix_timestamp >= vault.unlock_time,
            ErrorCode::StillLocked
        );
        
        vault.balance = vault.balance
            .checked_sub(amount)
            .ok_or(ErrorCode::InsufficientBalance)?;
        
        msg!("Withdrawal with Anchor Sysvar protection completed");
        Ok(())
    }

    /// ✅ SECURE: Multiple Sysvars All Validated
    pub fn complex_time_logic(
        ctx: Context<SecureComplex>,
    ) -> Result<()> {
        msg!("✓ Complex logic with all sysvars validated");
        
        // ✅ BEST PRACTICE: Use get() for all sysvars
        let clock = Clock::get()?;
        let rent = Rent::get()?;
        
        msg!("All values from real sysvars:");
        msg!("  Timestamp: {}", clock.unix_timestamp);
        msg!("  Slot: {}", clock.slot);
        msg!("  Epoch: {}", clock.epoch);
        msg!("  Rent per byte: {}", rent.lamports_per_byte_year);
        
        msg!("✓ ALL values are real and cannot be manipulated");
        
        // Business logic based on real blockchain state
        // No possibility of manipulation
        
        Ok(())
    }

    /// ✅ SECURE: Manual Validation Example
    /// 
    /// Shows explicit validation pattern when you need to accept
    /// sysvar as parameter (e.g., for Anchor constraints).
    pub fn manual_sysvar_validation(
        ctx: Context<SecureManual>,
    ) -> Result<()> {
        msg!("✓ Manual sysvar validation pattern");
        
        // ✅ PATTERN: Validate EVERY sysvar account
        require_keys_eq!(
            ctx.accounts.clock.key(),
            sysvar::clock::ID,
            ErrorCode::InvalidClockSysvar
        );
        
        require_keys_eq!(
            ctx.accounts.rent.key(),
            sysvar::rent::ID,
            ErrorCode::InvalidRentSysvar
        );
        
        msg!("✓ All sysvar addresses validated");
        
        // Now safe to deserialize
        let clock = Clock::from_account_info(&ctx.accounts.clock)?;
        let rent = Rent::from_account_info(&ctx.accounts.rent)?;
        
        msg!("Using validated sysvars:");
        msg!("  Clock: {}", clock.unix_timestamp);
        msg!("  Rent: {}", rent.lamports_per_byte_year);
        
        Ok(())
    }
}

#[derive(Accounts)]
pub struct SecureWithdrawal<'info> {
    #[account(mut)]
    pub vault: Account<'info, Vault>,
    
    pub authority: Signer<'info>,
    
    /// ✅ PROTECTED: Will validate address before use
    /// CHECK: Manually validated against sysvar::clock::ID
    pub clock: AccountInfo<'info>,
}

#[derive(Accounts)]
pub struct SecureWithdrawalV2<'info> {
    #[account(mut)]
    pub vault: Account<'info, Vault>,
    
    pub authority: Signer<'info>,
    
    // ✅ BEST PRACTICE: No clock parameter needed!
    // Will use Clock::get() instead
}

#[derive(Accounts)]
pub struct SecureRent<'info> {
    /// CHECK: Manually validated against sysvar::rent::ID
    pub rent: AccountInfo<'info>,
}

#[derive(Accounts)]
pub struct SecureRentV2<'info> {
    // ✅ No rent parameter - using Rent::get()
}

#[derive(Accounts)]
pub struct SecureSlot<'info> {
    /// CHECK: Validated against sysvar::clock::ID
    pub clock: AccountInfo<'info>,
}

#[derive(Accounts)]
pub struct SecureEpoch<'info> {
    #[account(mut)]
    pub stake_account: Account<'info, StakeAccount>,
    
    // ✅ No clock parameter - using Clock::get()
}

#[derive(Accounts)]
pub struct SecureAnchorSysvar<'info> {
    #[account(mut)]
    pub vault: Account<'info, Vault>,
    
    pub authority: Signer<'info>,
    
    /// ✅ ANCHOR'S PROTECTION: Sysvar<'info, Clock>
    /// Automatically validates the account is the real Clock sysvar
    pub clock: Sysvar<'info, Clock>,
}

#[derive(Accounts)]
pub struct SecureComplex<'info> {
    // ✅ No sysvar parameters - using get() for all
}

#[derive(Accounts)]
pub struct SecureManual<'info> {
    /// CHECK: Manually validated in instruction
    pub clock: AccountInfo<'info>,
    
    /// CHECK: Manually validated in instruction
    pub rent: AccountInfo<'info>,
}

#[account]
pub struct Vault {
    pub owner: Pubkey,
    pub balance: u64,
    pub unlock_time: i64,
}

#[account]
pub struct StakeAccount {
    pub owner: Pubkey,
    pub amount: u64,
    pub start_epoch: u64,
}

#[error_code]
pub enum ErrorCode {
    #[msg("Invalid sysvar account provided")]
    InvalidSysvar,
    
    #[msg("Invalid Clock sysvar")]
    InvalidClockSysvar,
    
    #[msg("Invalid Rent sysvar")]
    InvalidRentSysvar,
    
    #[msg("Vault is still time-locked")]
    StillLocked,
    
    #[msg("Insufficient balance")]
    InsufficientBalance,
    
    #[msg("Invalid epoch calculation")]
    InvalidEpoch,
    
    #[msg("Arithmetic overflow or underflow")]
    ArithmeticOverflow,
}

// ═══════════════════════════════════════════════════════════════════════════
// EDUCATIONAL NOTES: SYSVAR VALIDATION STRATEGIES
// ═══════════════════════════════════════════════════════════════════════════
//
// THREE APPROACHES TO SECURE SYSVAR ACCESS:
//
// APPROACH 1: Use get() - BEST PRACTICE ⭐
//
// Pattern:
//   let clock = Clock::get()?;
//   let rent = Rent::get()?;
//
// Advantages:
//   ✓ No user input involved
//   ✓ Direct syscall to runtime
//   ✓ Impossible to manipulate
//   ✓ Simplest code
//   ✓ Most gas efficient
//
// Disadvantages:
//   ✗ None! This is the best approach
//
// When to use:
//   - ALWAYS, unless you have specific reason not to
//   - Default choice for all sysvar access
//
// APPROACH 2: Validate AccountInfo - GOOD
//
// Pattern:
//   pub clock: AccountInfo<'info>
//   
//   require_keys_eq!(
//       clock.key(),
//       sysvar::clock::ID,
//       ErrorCode::InvalidSysvar
//   );
//   let clock = Clock::from_account_info(&clock)?;
//
// Advantages:
//   ✓ Safe - validates address
//   ✓ Flexible for complex constraints
//   ✓ Clear validation in code
//
// Disadvantages:
//   ✗ More verbose than get()
//   ✗ Slightly more gas
//   ✗ Easy to forget validation
//
// When to use:
//   - When you need the account for Anchor constraints
//   - When building reusable validation functions
//   - When get() is not available for specific sysvar
//
// APPROACH 3: Anchor's Sysvar<'info, T> - GOOD
//
// Pattern:
//   pub clock: Sysvar<'info, Clock>
//
// Advantages:
//   ✓ Automatic address validation
//   ✓ Type-safe
//   ✓ Clean syntax
//   ✓ Anchor handles validation
//
// Disadvantages:
//   ✗ Requires account parameter (user must pass it)
//   ✗ Slightly more gas than get()
//   ✗ Not available for all sysvar types
//
// When to use:
//   - When you prefer Anchor's abstractions
//   - When consistency with Account<'info, T> pattern
//   - When building with heavy Anchor usage
//
// COMPARISON TABLE:
//
// | Approach          | Safety | Gas  | Code | User Input |
// |-------------------|--------|------|------|------------|
// | Clock::get()      | ✓✓✓    | ✓✓✓  | ✓✓✓  | None      |
// | Validate + from() | ✓✓✓    | ✓✓   | ✓✓   | Required  |
// | Sysvar<'info, T>  | ✓✓✓    | ✓✓   | ✓✓✓  | Required  |
// | Raw AccountInfo   | ✗✗✗    | ✓✓✓  | ✓    | Required  |
//
// SYSVAR ADDRESSES (for validation):
//
// use anchor_lang::solana_program::sysvar;
//
// sysvar::clock::ID              - Clock sysvar
// sysvar::rent::ID               - Rent sysvar
// sysvar::epoch_schedule::ID     - EpochSchedule
// sysvar::fees::ID               - Fees (deprecated)
// sysvar::recent_blockhashes::ID - RecentBlockhashes
// sysvar::slot_hashes::ID        - SlotHashes
// sysvar::slot_history::ID       - SlotHistory
// sysvar::stake_history::ID      - StakeHistory
// sysvar::instructions::ID       - Instructions sysvar
//
// VALIDATION TEMPLATE:
//
// For any sysvar validation:
//
// ```rust
// require_keys_eq!(
//     ctx.accounts.sysvar_account.key(),
//     sysvar::SYSVAR_NAME::ID,  // Replace with actual sysvar
//     ErrorCode::InvalidSysvar
// );
// ```
//
// WHY ADDRESS VALIDATION WORKS:
//
// Sysvar addresses are HARDCODED and UNCHANGING:
// - Clock is ALWAYS at SysvarC1ock11111111111111111111111111111111
// - Rent is ALWAYS at SysvarRent111111111111111111111111111111111
// - etc.
//
// Attacker cannot:
//   ✗ Create account at these addresses (owned by sysvar program)
//   ✗ Modify sysvar program (controlled by runtime)
//   ✗ Change sysvar data (updated by runtime only)
//
// By validating address, you GUARANTEE you're reading runtime data.
//
// PERFORMANCE CONSIDERATIONS:
//
// Clock::get() cost:
//   - One syscall to runtime
//   - ~100 compute units
//   - Negligible
//
// Validate + from_account_info() cost:
//   - Account lookup
//   - Address comparison
//   - Deserialization
//   - ~200 compute units
//   - Still negligible for most programs
//
// Recommendation: ALWAYS use get() unless you have specific reason.
//
// TESTING SYSVAR VALIDATION:
//
// Test cases:
//   1. Valid sysvar account (should pass)
//   2. Fake account with matching data structure (should fail)
//   3. Different sysvar (wrong type) (should fail)
//   4. Regular account (should fail)
//   5. Using get() (should always work)
//
// Example test:
// ```typescript
// it("rejects fake clock sysvar", async () => {
//   const fakeClockAccount = await createFakeClock();
//   
//   try {
//     await program.methods
//       .timeLockedWithdrawal(amount)
//       .accounts({
//         clock: fakeClockAccount,  // Fake!
//         ...
//       })
//       .rpc();
//     
//     expect.fail("Should reject fake clock");
//   } catch (err) {
//     expect(err.message).to.include("InvalidSysvar");
//   }
// });
// ```
//
// COMMON MISTAKES TO AVOID:
//
// ✗ Using from_account_info() without validation
// ✗ Validating after deserialization (too late!)
// ✗ Trusting account name indicates sysvar
// ✗ Assuming runtime validates user-provided sysvars
// ✗ Not testing with fake sysvar accounts
//
// CODE REVIEW CHECKLIST:
//
// For sysvar usage:
//   ☐ Using Clock::get() / Rent::get() when possible?
//   ☐ If accepting as parameter, is address validated?
//   ☐ Validation happens BEFORE from_account_info()?
//   ☐ Using correct sysvar::X::ID for validation?
//   ☐ Tests include fake sysvar rejection?
//   ☐ Error message clear about invalid sysvar?
//
// MIGRATION GUIDE:
//
// Converting unsafe to safe:
//
// Before (UNSAFE):
//   pub clock: AccountInfo<'info>
//   
//   let clock = Clock::from_account_info(&ctx.accounts.clock)?;
//
// After (SAFE - Option 1):
//   // Remove clock parameter entirely
//   
//   let clock = Clock::get()?;
//
// After (SAFE - Option 2):
//   pub clock: AccountInfo<'info>
//   
//   require_keys_eq!(ctx.accounts.clock.key(), sysvar::clock::ID, ...);
//   let clock = Clock::from_account_info(&ctx.accounts.clock)?;
//
// After (SAFE - Option 3):
//   pub clock: Sysvar<'info, Clock>
//   
//   // Automatic validation by Anchor
//
// REAL-WORLD ADVICE:
//
// 1. Default to Clock::get() and Rent::get()
// 2. Only accept sysvars as parameters when you must
// 3. Always validate immediately if accepting as parameter
// 4. Document WHY you're not using get() if not
// 5. Test thoroughly with fake sysvar attempts
//
// REMEMBER:
// Sysvars look special but they're just accounts. If you accept them
// from users, YOU must validate they're real. Better yet, use get()
// and avoid user input entirely. This is one of the easiest
// vulnerabilities to fix - just use Clock::get()!
