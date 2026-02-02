use anchor_lang::prelude::*;

declare_id!("InitVu1nerrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrr");

#[program]
pub mod init_vulnerable {
    use super::*;

    /// ❌ VULNERABLE: Initialization Without Guard
    /// 
    /// This function initializes an account but has NO protection against
    /// being called multiple times on the same account. Attacker can "re-initialize"
    /// to reset state or claim ownership.
    /// 
    /// ATTACK SCENARIO:
    /// 1. Alice calls initialize, becomes owner of vault
    /// 2. Alice deposits 10,000 SOL into vault
    /// 3. Bob calls initialize AGAIN on same vault
    /// 4. Bob becomes new owner (state reset!)
    /// 5. Bob withdraws Alice's 10,000 SOL
    /// 
    /// REAL-WORLD IMPACT: Complete account takeover, theft of all funds
    pub fn initialize_vault(
        ctx: Context<VulnerableInit>,
        owner: Pubkey,
    ) -> Result<()> {
        msg!("⚠️ DANGER: Initializing without checking if already initialized");
        
        let vault = &mut ctx.accounts.vault;
        
        // ❌ NO CHECK if vault is already initialized!
        // This function can be called REPEATEDLY on the same account
        
        msg!("Setting owner to: {}", owner);
        msg!("⚠️ This could be OVERWRITING an existing owner!");
        
        // ⚠️ CRITICAL VULNERABILITY: Blindly overwrites all fields
        vault.owner = owner;
        vault.balance = 0;  // ⚠️ RESETS balance to 0!
        vault.created_at = Clock::get()?.unix_timestamp;
        
        msg!("Vault 'initialized' (might be re-initialization!)");
        msg!("⚠️ Previous owner's funds could be stolen!");
        
        Ok(())
    }

    /// ❌ VULNERABLE: Token Mint Re-initialization
    /// 
    /// Allows re-initialization of mint authority, enabling mint takeover.
    pub fn initialize_mint(
        ctx: Context<VulnerableMintInit>,
        authority: Pubkey,
    ) -> Result<()> {
        msg!("⚠️ Initializing mint without protection");
        
        let mint_config = &mut ctx.accounts.mint_config;
        
        // ❌ No initialization guard
        mint_config.authority = authority;
        mint_config.total_supply = 0;
        
        msg!("Mint authority set to: {}", authority);
        msg!("⚠️ Could be stealing mint control from original creator!");
        
        Ok(())
    }

    /// ❌ VULNERABLE: Using Manual is_initialized Flag (Incorrectly)
    /// 
    /// Has an is_initialized flag but doesn't actually check it!
    pub fn initialize_with_flag(
        ctx: Context<VulnerableFlagInit>,
        owner: Pubkey,
    ) -> Result<()> {
        msg!("⚠️ Has flag but doesn't check it!");
        
        let account = &mut ctx.accounts.user_account;
        
        // ❌ CRITICAL ERROR: Sets flag but never checks if it's already true!
        // This is like having a lock but never checking if door is locked
        
        msg!("is_initialized before: {}", account.is_initialized);
        
        // Should check: require!(!account.is_initialized, ...);
        // But doesn't! ⚠️
        
        account.is_initialized = true;
        account.owner = owner;
        account.balance = 0;
        
        msg!("Flag set to true (but was never checked!)");
        msg!("⚠️ Re-initialization possible!");
        
        Ok(())
    }

    /// ❌ VULNERABLE: Config Update That Should Only Init Once
    /// 
    /// Administrative function that should only set config once,
    /// but can be called repeatedly to change settings.
    pub fn set_config(
        ctx: Context<VulnerableConfig>,
        fee_percentage: u16,
        admin: Pubkey,
    ) -> Result<()> {
        msg!("⚠️ Setting config without initialization protection");
        
        let config = &mut ctx.accounts.config;
        
        // ❌ No check if this is first time or re-initialization
        config.admin = admin;
        config.fee_percentage = fee_percentage;
        config.is_active = true;
        
        msg!("Config set - admin: {}, fee: {}%", admin, fee_percentage);
        msg!("⚠️ Attacker could change admin and fees!");
        
        Ok(())
    }

    /// ❌ VULNERABLE: Using init_if_needed Incorrectly
    /// 
    /// The init_if_needed constraint is DANGEROUS if you assume
    /// the account is always newly initialized.
    pub fn setup_user(
        ctx: Context<VulnerableInitIfNeeded>,
        initial_balance: u64,
    ) -> Result<()> {
        msg!("⚠️ Using init_if_needed unsafely");
        
        let user = &mut ctx.accounts.user_account;
        
        // ❌ PROBLEM: If account already exists, this doesn't fail
        // but the code below assumes it's a fresh account!
        
        msg!("Setting initial balance to: {}", initial_balance);
        
        // ⚠️ If account exists, this OVERWRITES existing balance!
        user.balance = initial_balance;
        user.last_update = Clock::get()?.unix_timestamp;
        
        msg!("User setup (might have overwritten existing data!)");
        
        Ok(())
    }

    /// ❌ VULNERABLE: Discriminator Not Set/Checked
    /// 
    /// Custom account without Anchor's automatic discriminator.
    pub fn raw_init_account(
        ctx: Context<VulnerableRawInit>,
        owner: Pubkey,
    ) -> Result<()> {
        msg!("⚠️ Raw initialization without discriminator");
        
        let account_info = &ctx.accounts.raw_account;
        
        // ❌ No discriminator check
        // Anyone can call this repeatedly
        
        let mut data = account_info.try_borrow_mut_data()?;
        
        // Manually serialize without discriminator
        data[0..32].copy_from_slice(owner.as_ref());
        data[32..40].copy_from_slice(&0u64.to_le_bytes());
        
        msg!("Account initialized (no protection against re-init!)");
        
        Ok(())
    }

    /// ❌ VULNERABLE: PDA Init Without Proper Constraints
    /// 
    /// Creates PDA but doesn't use init constraint properly.
    pub fn create_user_pda(
        ctx: Context<VulnerablePDAInit>,
        bump: u8,
    ) -> Result<()> {
        msg!("⚠️ Creating PDA without init protection");
        
        let pda = &mut ctx.accounts.user_pda;
        
        // ❌ No init constraint used
        // If PDA already exists, this overwrites it
        
        pda.owner = ctx.accounts.user.key();
        pda.bump = bump;
        pda.data = 0;
        
        msg!("PDA created (could be overwriting existing PDA!)");
        
        Ok(())
    }
}

#[derive(Accounts)]
pub struct VulnerableInit<'info> {
    /// ❌ CRITICAL VULNERABILITY: Using mut without init
    /// This allows the account to exist already and be overwritten!
    #[account(mut)]
    pub vault: Account<'info, Vault>,
    
    #[account(mut)]
    pub payer: Signer<'info>,
    
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct VulnerableMintInit<'info> {
    /// ❌ Can be called multiple times on same account
    #[account(mut)]
    pub mint_config: Account<'info, MintConfig>,
    
    pub authority: Signer<'info>,
}

#[derive(Accounts)]
pub struct VulnerableFlagInit<'info> {
    /// ❌ Has flag but doesn't check it in instruction
    #[account(mut)]
    pub user_account: Account<'info, UserAccount>,
    
    pub authority: Signer<'info>,
}

#[derive(Accounts)]
pub struct VulnerableConfig<'info> {
    /// ❌ Config can be overwritten
    #[account(mut)]
    pub config: Account<'info, Config>,
    
    pub admin: Signer<'info>,
}

#[derive(Accounts)]
pub struct VulnerableInitIfNeeded<'info> {
    /// ❌ DANGEROUS: init_if_needed doesn't fail if exists
    /// Code assumes fresh account but it might not be!
    #[account(
        init_if_needed,
        payer = payer,
        space = 8 + UserAccount::INIT_SPACE
    )]
    pub user_account: Account<'info, UserAccount>,
    
    #[account(mut)]
    pub payer: Signer<'info>,
    
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct VulnerableRawInit<'info> {
    /// ❌ Raw account - no Anchor protections
    /// CHECK: No initialization protection
    #[account(mut)]
    pub raw_account: AccountInfo<'info>,
}

#[derive(Accounts)]
pub struct VulnerablePDAInit<'info> {
    /// ❌ PDA without init constraint
    #[account(mut)]
    pub user_pda: Account<'info, UserPDA>,
    
    pub user: Signer<'info>,
    
    pub system_program: Program<'info, System>,
}

#[account]
#[derive(InitSpace)]
pub struct Vault {
    pub owner: Pubkey,
    pub balance: u64,
    pub created_at: i64,
}

#[account]
#[derive(InitSpace)]
pub struct MintConfig {
    pub authority: Pubkey,
    pub total_supply: u64,
}

#[account]
#[derive(InitSpace)]
pub struct UserAccount {
    pub is_initialized: bool,
    pub owner: Pubkey,
    pub balance: u64,
}

#[account]
#[derive(InitSpace)]
pub struct Config {
    pub admin: Pubkey,
    pub fee_percentage: u16,
    pub is_active: bool,
}

#[account]
#[derive(InitSpace)]
pub struct UserPDA {
    pub owner: Pubkey,
    pub bump: u8,
    pub data: u64,
}

#[error_code]
pub enum ErrorCode {
    #[msg("Account is already initialized")]
    AlreadyInitialized,
}

// ═══════════════════════════════════════════════════════════════════════════
// EDUCATIONAL NOTES: UNDERSTANDING INITIALIZATION VULNERABILITIES
// ═══════════════════════════════════════════════════════════════════════════
//
// WHAT IS INITIALIZATION REPLAY?
//
// Initialization replay occurs when an initialization function can be called
// MULTIPLE TIMES on the same account, allowing attackers to:
// - Reset account state
// - Claim ownership of existing accounts
// - Steal funds by overwriting balance
// - Take control of protocol configurations
//
// WHY IT'S DANGEROUS:
//
// Unlike other blockchains where contract deployment is one-time:
// - Solana accounts can be rewritten
// - Instructions can be called repeatedly
// - No automatic initialization protection
// - YOU must prevent re-initialization
//
// ATTACK MECHANICS:
//
// Scenario 1: Vault Takeover
//   T0: Alice calls initialize_vault(alice)
//       vault.owner = alice, vault.balance = 0
//   T1: Alice deposits 10,000 SOL
//       vault.balance = 10,000
//   T2: Bob calls initialize_vault(bob) on SAME account
//       vault.owner = bob, vault.balance = 0  ← RESET!
//   T3: Bob withdraws (he's now owner)
//       Alice's 10,000 SOL stolen
//
// Scenario 2: Mint Authority Takeover
//   T0: Protocol deploys mint with authority = multisig
//   T1: Attacker calls initialize_mint(attacker) on same mint config
//   T2: Attacker now controls mint
//   T3: Attacker mints unlimited tokens
//
// Scenario 3: Config Manipulation
//   T0: Protocol sets admin = governance, fee = 1%
//   T1: Attacker calls set_config(attacker, 99%)
//   T2: Attacker is now admin with 99% fees
//   T3: All protocol fees go to attacker
//
// HOW ATTACKERS FIND VULNERABLE ACCOUNTS:
//
// 1. Scan for programs with init functions
// 2. Find accounts created by those functions
// 3. Check if accounts have high value (balances, authority)
// 4. Call init function again on valuable accounts
// 5. Profit from account takeover
//
// WHY ANCHOR'S DISCRIMINATOR MATTERS:
//
// When you use #[account], Anchor adds 8-byte discriminator:
//   [discriminator (8 bytes)][your data (N bytes)]
//
// Discriminator = hash("account:AccountName")[..8]
//
// On initialization:
//   1. Anchor checks: Does discriminator exist?
//   2. If yes: Error (already initialized)
//   3. If no: Write discriminator, then your data
//
// On future accesses:
//   1. Anchor reads discriminator
//   2. Compares to expected value
//   3. If mismatch: Error
//
// This prevents:
//   ✓ Re-initialization (discriminator already set)
//   ✓ Type confusion (wrong discriminator)
//   ✓ Uninitialized access (no discriminator)
//
// VULNERABLE PATTERNS:
//
// Pattern 1: mut without init
//   #[account(mut)]
//   pub my_account: Account<'info, MyAccount>
//   
//   Problem: Account can already exist and be overwritten
//
// Pattern 2: Manual flag without check
//   pub is_initialized: bool
//   
//   account.is_initialized = true;  // Sets but doesn't check!
//   
//   Problem: Flag is set but never validated
//
// Pattern 3: init_if_needed with assumption
//   #[account(init_if_needed, ...)]
//   pub account: Account<'info, T>
//   
//   account.balance = initial;  // Assumes fresh!
//   
//   Problem: Might overwrite existing data
//
// Pattern 4: Raw AccountInfo
//   pub account: AccountInfo<'info>
//   
//   // Manual serialization without checks
//   
//   Problem: No automatic protections
//
// COMPARISON: EVM vs SOLANA:
//
// EVM (Solidity):
//   - constructor() runs ONCE at deployment
//   - Cannot be called again
//   - Automatic protection
//
// Solana:
//   - No automatic one-time guarantee
//   - Instructions can be called repeatedly
//   - YOU must prevent re-initialization
//
// THE init_if_needed DANGER:
//
// #[account(init_if_needed)] means:
//   - If account doesn't exist: Initialize it
//   - If account exists: Do nothing (don't fail!)
//
// This is DANGEROUS if your code assumes fresh account:
//
//   #[account(init_if_needed, ...)]
//   pub account: Account<'info, MyAccount>
//   
//   // Instruction body
//   account.balance = initial_value;  // ⚠️ OVERWRITES if exists!
//
// Safe usage requires handling both cases:
//
//   if account.balance == 0 {  // First time
//       account.balance = initial_value;
//   } else {  // Already exists
//       // Different logic or validation
//   }
//
// DETECTION IN CODE REVIEW:
//
// Red flags:
//   ⚠️ #[account(mut)] on initialization function
//   ⚠️ is_initialized flag set but not checked
//   ⚠️ init_if_needed with unconditional writes
//   ⚠️ No discriminator on custom accounts
//   ⚠️ Manual AccountInfo serialization
//   ⚠️ No "already initialized" error handling
//
// REAL-WORLD IMPACT:
//
// - Vault takeovers: Direct fund theft
// - Authority hijacking: Protocol control
// - Config manipulation: Fee stealing
// - State reset: Loss of history/balances
// - Access control bypass: Unauthorized operations
//
// TESTING FOR VULNERABILITY:
//
// Test cases:
//   1. Initialize account (should succeed)
//   2. Try to initialize AGAIN (should fail!)
//   3. Check state unchanged after failed re-init
//   4. Verify error message is clear
//   5. Test with valuable state (balance > 0)
//
// Example test:
// ```typescript
// it("prevents re-initialization", async () => {
//   // First init
//   await program.methods.initialize(owner1).rpc();
//   
//   // Try second init with different owner
//   try {
//     await program.methods.initialize(owner2).rpc();
//     expect.fail("Should reject re-initialization");
//   } catch (err) {
//     expect(err.message).to.include("AlreadyInitialized");
//   }
//   
//   // Verify owner unchanged
//   const account = await program.account.vault.fetch(vaultPubkey);
//   expect(account.owner).to.equal(owner1);
// });
// ```
//
// REMEMBER:
// In Solana, initialization is just another instruction call. Without
// explicit guards, attackers can call it repeatedly to reset state and
// steal control. ALWAYS use proper initialization protection!
