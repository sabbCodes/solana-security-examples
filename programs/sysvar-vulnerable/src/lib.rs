use anchor_lang::prelude::*;
use anchor_lang::solana_program::sysvar;

declare_id!("SysvarVu1nerrrrrrrrrrrrrrrrrrrrrrrrrrrrrr");

#[program]
pub mod sysvar_vulnerable {
    use super::*;

    /// ❌ VULNERABLE: Unchecked Sysvar Account
    /// 
    /// This function accepts a "clock" account from the user without validating
    /// that it's actually the Clock sysvar. Attacker can pass a fake account
    /// with manipulated timestamp.
    /// 
    /// ATTACK SCENARIO:
    /// 1. Vault has time-lock: can't withdraw until timestamp >= unlock_time
    /// 2. Attacker creates fake account with Clock data structure
    /// 3. Attacker sets fake timestamp to far future
    /// 4. Attacker passes fake "clock" to this function
    /// 5. Time check passes with fake timestamp
    /// 6. Attacker withdraws early!
    /// 
    /// REAL-WORLD IMPACT: Time-locked funds released prematurely
    pub fn time_locked_withdrawal(
        ctx: Context<VulnerableWithdrawal>,
        amount: u64,
    ) -> Result<()> {
        msg!("⚠️ DANGER: Processing withdrawal with unvalidated clock");
        
        // ❌ CRITICAL VULNERABILITY: Accepts clock account from user input
        // Never validates it's the REAL Clock sysvar!
        let clock_account = &ctx.accounts.clock;
        
        // ❌ Deserializes whatever account user provided
        let clock = Clock::from_account_info(clock_account)?;
        
        msg!("Clock timestamp: {}", clock.unix_timestamp);
        msg!("⚠️ This could be a FAKE timestamp from attacker!");
        
        let vault = &mut ctx.accounts.vault;
        
        // Check if unlock time has passed (using potentially fake clock!)
        require!(
            clock.unix_timestamp >= vault.unlock_time,
            ErrorCode::StillLocked
        );
        
        msg!("✓ Time check passed (but with unvalidated clock!)");
        
        // ⚠️ PROBLEM: If attacker provided fake clock with manipulated
        // timestamp, they bypass the time lock entirely
        
        vault.balance = vault.balance
            .checked_sub(amount)
            .ok_or(ErrorCode::InsufficientBalance)?;
        
        msg!("Withdrawal processed (time lock potentially bypassed!)");
        Ok(())
    }

    /// ❌ VULNERABLE: Rent Sysvar Manipulation
    /// 
    /// Function that uses Rent sysvar for calculation without validation.
    /// Attacker can provide fake rent values.
    pub fn calculate_rent_exempt(
        ctx: Context<VulnerableRent>,
        data_size: usize,
    ) -> Result<()> {
        msg!("⚠️ Calculating rent with unvalidated Rent sysvar");
        
        // ❌ Accepts rent sysvar from user
        let rent_account = &ctx.accounts.rent;
        
        // ❌ Deserializes whatever user provided
        let rent = Rent::from_account_info(rent_account)?;
        
        msg!("Rent exemption threshold: {}", rent.minimum_balance(data_size));
        msg!("⚠️ This value could be manipulated!");
        
        // ⚠️ Business logic based on potentially fake rent values
        let min_balance = rent.minimum_balance(data_size);
        
        // If attacker provides fake rent with lower values,
        // they can create under-funded accounts that violate rent requirements
        
        msg!("Using rent calculation (potentially fake!)");
        Ok(())
    }

    /// ❌ VULNERABLE: Slot-Based Logic Manipulation
    /// 
    /// Uses slot number for game mechanics or randomness.
    /// Attacker can provide fake slot numbers.
    pub fn slot_based_reward(
        ctx: Context<VulnerableSlot>,
    ) -> Result<()> {
        msg!("⚠️ DANGER: Slot-based logic with unvalidated clock");
        
        // ❌ Accepts clock from user
        let clock_account = &ctx.accounts.clock;
        let clock = Clock::from_account_info(clock_account)?;
        
        msg!("Current slot: {}", clock.slot);
        
        // ⚠️ VULNERABLE: Using potentially fake slot for game logic
        let reward_multiplier = if clock.slot % 10 == 0 {
            2 // Double rewards on every 10th slot
        } else {
            1
        };
        
        msg!("Reward multiplier: {}x", reward_multiplier);
        msg!("⚠️ Attacker could manipulate slot to always get 2x rewards!");
        
        // Attacker creates fake clock with slot = 10, 20, 30, etc.
        // Always gets double rewards!
        
        Ok(())
    }

    /// ❌ VULNERABLE: Epoch-Based Staking Calculation
    /// 
    /// Calculates staking rewards based on epoch from Clock sysvar.
    /// Fake epoch values can manipulate reward calculations.
    pub fn calculate_staking_reward(
        ctx: Context<VulnerableEpoch>,
    ) -> Result<()> {
        msg!("⚠️ Calculating rewards with unvalidated clock");
        
        // ❌ User-provided clock
        let clock_account = &ctx.accounts.clock;
        let clock = Clock::from_account_info(clock_account)?;
        
        let stake = &mut ctx.accounts.stake_account;
        
        msg!("Current epoch: {}", clock.epoch);
        msg!("Stake started at epoch: {}", stake.start_epoch);
        
        // ⚠️ Calculate rewards based on potentially fake epoch
        let epochs_staked = clock.epoch
            .checked_sub(stake.start_epoch)
            .ok_or(ErrorCode::InvalidEpoch)?;
        
        msg!("Epochs staked: {}", epochs_staked);
        msg!("⚠️ Could be manipulated by fake clock!");
        
        // If attacker provides fake clock with inflated epoch,
        // they get rewards for time they didn't actually stake
        let reward = stake.amount
            .checked_mul(epochs_staked)
            .and_then(|r| r.checked_div(100))
            .ok_or(ErrorCode::ArithmeticOverflow)?;
        
        msg!("Calculated reward: {} (potentially inflated!)", reward);
        
        Ok(())
    }

    /// ❌ VULNERABLE: Using Multiple Sysvars Without Validation
    /// 
    /// Shows how multiple sysvar vulnerabilities can compound.
    pub fn complex_time_logic(
        ctx: Context<VulnerableComplex>,
    ) -> Result<()> {
        msg!("⚠️ DANGER: Complex logic with multiple unvalidated sysvars");
        
        // ❌ All sysvars accepted from user without validation
        let clock = Clock::from_account_info(&ctx.accounts.clock)?;
        let rent = Rent::from_account_info(&ctx.accounts.rent)?;
        
        msg!("Timestamp: {}", clock.unix_timestamp);
        msg!("Slot: {}", clock.slot);
        msg!("Epoch: {}", clock.epoch);
        msg!("Rent lamports per byte: {}", rent.lamports_per_byte_year);
        
        msg!("⚠️ ALL of these values could be fake!");
        msg!("⚠️ Attacker controls ENTIRE state of 'reality' for this program");
        
        // Business logic based on multiple fake values = complete manipulation
        
        Ok(())
    }
}

#[derive(Accounts)]
pub struct VulnerableWithdrawal<'info> {
    #[account(mut)]
    pub vault: Account<'info, Vault>,
    
    pub authority: Signer<'info>,
    
    /// CHECK: ❌ CRITICAL VULNERABILITY
    /// This account is assumed to be the Clock sysvar but is NEVER validated!
    /// Attacker can pass ANY account with Clock-like data structure.
    /// 
    /// The program will happily deserialize it and use the fake data.
    pub clock: AccountInfo<'info>,
}

#[derive(Accounts)]
pub struct VulnerableRent<'info> {
    /// CHECK: ❌ Unvalidated rent sysvar
    pub rent: AccountInfo<'info>,
}

#[derive(Accounts)]
pub struct VulnerableSlot<'info> {
    /// CHECK: ❌ Unvalidated clock for slot-based logic
    pub clock: AccountInfo<'info>,
}

#[derive(Accounts)]
pub struct VulnerableEpoch<'info> {
    #[account(mut)]
    pub stake_account: Account<'info, StakeAccount>,
    
    /// CHECK: ❌ Unvalidated clock for epoch calculation
    pub clock: AccountInfo<'info>,
}

#[derive(Accounts)]
pub struct VulnerableComplex<'info> {
    /// CHECK: ❌ Multiple unvalidated sysvars
    pub clock: AccountInfo<'info>,
    
    /// CHECK: ❌ Unvalidated rent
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
// EDUCATIONAL NOTES: UNDERSTANDING SYSVAR VULNERABILITIES
// ═══════════════════════════════════════════════════════════════════════════
//
// WHAT ARE SYSVARS?
//
// Sysvars (System Variables) are special accounts maintained by the Solana
// runtime that provide information about the blockchain state:
//
// - Clock: Timestamp, slot, epoch
// - Rent: Rent calculation parameters
// - EpochSchedule: Epoch timing information
// - StakeHistory: Historical stake data
// - RecentBlockhashes: Recent blockhashes
// - Fees: Fee calculation parameters
//
// SYSVAR ADDRESSES (Hardcoded):
//
// Clock:     SysvarC1ock11111111111111111111111111111111
// Rent:      SysvarRent111111111111111111111111111111111
// Others have similar deterministic addresses
//
// THE VULNERABILITY:
//
// Programs often accept sysvars as AccountInfo parameters:
//   pub clock: AccountInfo<'info>
//
// Then deserialize without validation:
//   let clock = Clock::from_account_info(&clock_account)?;
//
// PROBLEM: from_account_info() just deserializes the data.
// It doesn't verify the account address matches the real Clock sysvar!
//
// ATTACK MECHANICS:
//
// 1. Attacker creates regular account
// 2. Writes data matching Clock structure:
//    ```
//    Clock {
//        slot: 999999,
//        epoch: 100,
//        unix_timestamp: 9999999999,  // Far future
//        ...
//    }
//    ```
// 3. Passes fake account as "clock" parameter
// 4. Program deserializes it (succeeds - structure matches!)
// 5. Program uses fake values for business logic
// 6. Attacker manipulates program behavior
//
// REAL-WORLD ATTACK SCENARIOS:
//
// Scenario 1: Time-Lock Bypass
//   - Vault locks tokens until timestamp X
//   - Attacker creates fake Clock with timestamp > X
//   - Passes fake clock to withdrawal function
//   - Function thinks time lock expired
//   - Tokens released early
//
// Scenario 2: Reward Manipulation
//   - Staking rewards based on epochs elapsed
//   - Attacker creates fake Clock with inflated epoch
//   - Claims rewards for time they didn't stake
//   - Protocol loses funds
//
// Scenario 3: Rent Exploitation
//   - Account creation uses Rent sysvar for minimum balance
//   - Attacker provides fake Rent with lower values
//   - Creates accounts with insufficient rent
//   - Accounts should be purged but aren't
//
// Scenario 4: Randomness Manipulation
//   - Game uses slot % N for randomness
//   - Attacker creates fake Clock with favorable slot
//   - Always wins random draws
//   - Unfair advantage
//
// WHY FROM_ACCOUNT_INFO() IS UNSAFE:
//
// Clock::from_account_info() signature:
//   pub fn from_account_info(account: &AccountInfo) -> Result<Clock>
//
// It ONLY:
//   ✓ Checks data length matches Clock size
//   ✓ Deserializes the bytes into Clock struct
//
// It does NOT:
//   ✗ Verify account address is Clock sysvar address
//   ✗ Validate account is owned by sysvar program
//   ✗ Check any runtime guarantees
//
// COMPARISON: SAFE VS UNSAFE SYSVAR ACCESS:
//
// ❌ UNSAFE (accepts from user):
//    pub clock: AccountInfo<'info>
//    let clock = Clock::from_account_info(&ctx.accounts.clock)?;
//
// ✅ SAFE (validates address):
//    pub clock: AccountInfo<'info>
//    require_keys_eq!(clock.key(), sysvar::clock::ID, ...);
//    let clock = Clock::from_account_info(&ctx.accounts.clock)?;
//
// ✅ SAFER (direct syscall):
//    let clock = Clock::get()?;
//    // No user input involved!
//
// WHY DEVELOPERS MISS THIS:
//
// Misconceptions:
//   ✗ "Sysvars are special, runtime validates them"
//      → Only sysvars runtime passes are validated
//   
//   ✗ "from_account_info() checks it's a sysvar"
//      → No, it only deserializes
//   
//   ✗ "Account names indicate what they are"
//      → Names are meaningless, must validate address
//   
//   ✗ "Users won't bother creating fake sysvars"
//      → Creating accounts is trivial, high reward for attacker
//
// DETECTION IN CODE:
//
// Red flags:
//   ⚠️ pub clock: AccountInfo<'info>
//   ⚠️ Clock::from_account_info() without address check
//   ⚠️ Rent::from_account_info() without validation
//   ⚠️ Business logic depending on sysvar data
//   ⚠️ No require_keys_eq! for sysvar addresses
//
// EXPLOITATION DIFFICULTY:
//
// Difficulty: TRIVIAL
//   - Creating fake account: Easy
//   - Matching data structure: Easy
//   - Passing to program: Easy
//   - Testing payload: Easy
//
// This is one of the easiest Solana vulnerabilities to exploit!
//
// IMPACT ANALYSIS:
//
// Time-lock bypass:
//   - HIGH: Premature fund release
//   - Direct financial loss
//
// Reward manipulation:
//   - HIGH: Unearned rewards
//   - Protocol insolvency
//
// Rent manipulation:
//   - MEDIUM: Invalid account states
//   - Network spam potential
//
// Randomness manipulation:
//   - HIGH: Unfair advantage
//   - Game integrity compromised
//
// REMEMBER:
// Sysvars are NOT magically validated. If you accept them as parameters,
// YOU must validate their addresses. Better yet, use Clock::get() and
// similar methods that bypass user input entirely.
