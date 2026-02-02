use anchor_lang::prelude::*;

declare_id!("InitSecccccccccccccccccccccccccccccccccccc");

#[program]
pub mod init_secure {
    use super::*;

    /// ✅ SECURE: Initialization with Anchor's init Constraint
    /// 
    /// Uses Anchor's init constraint which automatically:
    /// 1. Checks account doesn't already have discriminator
    /// 2. Creates account with proper size
    /// 3. Writes discriminator
    /// 4. Prevents future re-initialization
    /// 
    /// PROTECTION MECHANISMS:
    /// - Anchor's discriminator prevents re-initialization
    /// - init constraint ensures account is fresh
    /// - Future calls will fail at deserialization
    /// 
    /// WHY THIS IS SECURE:
    /// - One-time initialization guaranteed
    /// - No way to overwrite existing account
    /// - Type-safe account creation
    pub fn initialize_vault(
        ctx: Context<SecureInit>,
        owner: Pubkey,
    ) -> Result<()> {
        msg!("✓ Initializing vault with Anchor protection");
        
        let vault = &mut ctx.accounts.vault;
        
        // ✅ PROTECTION: Anchor already verified this is first initialization
        // If account had discriminator, instruction would have failed
        
        msg!("Setting owner to: {}", owner);
        msg!("✓ This is guaranteed to be first-time initialization");
        
        vault.owner = owner;
        vault.balance = 0;
        vault.created_at = Clock::get()?.unix_timestamp;
        
        msg!("Vault securely initialized");
        msg!("✓ Re-initialization impossible (discriminator set)");
        
        Ok(())
    }

    /// ✅ SECURE: Separate Update Function
    /// 
    /// Separates initialization from updates. Update function
    /// can only be called on already-initialized accounts.
    pub fn update_vault(
        ctx: Context<SecureUpdate>,
        new_balance: u64,
    ) -> Result<()> {
        msg!("✓ Updating vault (not initializing)");
        
        let vault = &mut ctx.accounts.vault;
        
        // ✅ PROTECTION: Account<'info, Vault> ensures:
        // - Account has correct discriminator (is initialized)
        // - Account is of correct type
        // - Cannot be uninitialized account
        
        require_keys_eq!(
            vault.owner,
            ctx.accounts.owner.key(),
            ErrorCode::Unauthorized
        );
        
        vault.balance = new_balance;
        
        msg!("Vault updated by authorized owner");
        Ok(())
    }

    /// ✅ SECURE: Manual Initialization Guard
    /// 
    /// For cases where you can't use init constraint,
    /// shows how to manually protect against re-initialization.
    pub fn initialize_with_flag(
        ctx: Context<SecureFlagInit>,
        owner: Pubkey,
    ) -> Result<()> {
        msg!("✓ Initializing with manual flag protection");
        
        let account = &mut ctx.accounts.user_account;
        
        // ✅ CRITICAL: Check flag BEFORE doing anything
        require!(
            !account.is_initialized,
            ErrorCode::AlreadyInitialized
        );
        
        msg!("✓ Account not yet initialized - proceeding");
        
        // Now safe to initialize
        account.is_initialized = true;
        account.owner = owner;
        account.balance = 0;
        
        msg!("Account initialized with flag protection");
        
        Ok(())
    }

    /// ✅ SECURE: PDA with init Constraint
    /// 
    /// PDAs with seeds provide additional security because:
    /// 1. Same seeds always produce same address
    /// 2. init ensures one-time creation
    /// 3. Cannot be created twice
    pub fn create_user_pda(
        ctx: Context<SecurePDAInit>,
    ) -> Result<()> {
        msg!("✓ Creating PDA with init protection");
        
        let pda = &mut ctx.accounts.user_pda;
        
        // ✅ init constraint ensures this PDA didn't exist
        // Subsequent calls will fail because PDA already exists
        
        pda.owner = ctx.accounts.user.key();
        pda.bump = ctx.bumps.user_pda;
        pda.data = 0;
        
        msg!("PDA created securely");
        msg!("✓ Re-initialization impossible (already exists)");
        
        Ok(())
    }

    /// ✅ SECURE: Close and Recreate Pattern
    /// 
    /// If you need to "re-initialize", properly close the old
    /// account first, then create new one.
    pub fn close_vault(
        ctx: Context<SecureClose>,
    ) -> Result<()> {
        msg!("✓ Closing vault for re-creation");
        
        let vault = &ctx.accounts.vault;
        
        // Validate owner before closing
        require_keys_eq!(
            vault.owner,
            ctx.accounts.owner.key(),
            ErrorCode::Unauthorized
        );
        
        // Ensure balance is zero before closing
        require_eq!(
            vault.balance,
            0,
            ErrorCode::VaultNotEmpty
        );
        
        msg!("✓ Vault closed properly");
        msg!("Can now initialize new vault at different address");
        
        // Anchor's close constraint handles:
        // - Transferring lamports to destination
        // - Zeroing account data
        // - Making account eligible for re-allocation
        
        Ok(())
    }

    /// ✅ SECURE: init_if_needed Used Correctly
    /// 
    /// Shows SAFE usage of init_if_needed by handling both cases.
    pub fn safe_init_if_needed(
        ctx: Context<SecureInitIfNeeded>,
        initial_balance: u64,
    ) -> Result<()> {
        msg!("✓ Using init_if_needed safely");
        
        let user = &mut ctx.accounts.user_account;
        
        // ✅ SAFE PATTERN: Check if this is first initialization
        if user.balance == 0 && user.last_update == 0 {
            // First time - initialize
            msg!("First initialization - setting balance");
            user.balance = initial_balance;
            user.last_update = Clock::get()?.unix_timestamp;
        } else {
            // Already exists - different logic
            msg!("Account exists - adding to balance");
            user.balance = user.balance
                .checked_add(initial_balance)
                .ok_or(ErrorCode::ArithmeticOverflow)?;
            user.last_update = Clock::get()?.unix_timestamp;
        }
        
        msg!("Operation completed safely");
        Ok(())
    }

    /// ✅ SECURE: Version-Based Initialization
    /// 
    /// Uses version number to prevent re-initialization and
    /// enable safe migrations.
    pub fn initialize_versioned(
        ctx: Context<SecureVersionedInit>,
        owner: Pubkey,
    ) -> Result<()> {
        msg!("✓ Initializing with version protection");
        
        let account = &mut ctx.accounts.versioned_account;
        
        // ✅ Check version is 0 (uninitialized)
        require_eq!(
            account.version,
            0,
            ErrorCode::AlreadyInitialized
        );
        
        account.version = 1;  // Set to version 1
        account.owner = owner;
        account.data = 0;
        
        msg!("Account initialized at version 1");
        
        Ok(())
    }

    /// ✅ SECURE: Migration Pattern
    /// 
    /// Shows how to safely upgrade account structure using versions.
    pub fn migrate_to_v2(
        ctx: Context<SecureMigration>,
    ) -> Result<()> {
        msg!("✓ Migrating account to version 2");
        
        let account = &mut ctx.accounts.versioned_account;
        
        // ✅ Only migrate from v1 to v2
        require_eq!(
            account.version,
            1,
            ErrorCode::InvalidVersion
        );
        
        // Perform migration
        account.version = 2;
        // Add new fields, transform data, etc.
        
        msg!("Successfully migrated to version 2");
        
        Ok(())
    }

    /// ✅ SECURE: Authority-Based Init Protection
    /// 
    /// Combines init with authority validation for protocol configs.
    pub fn initialize_config(
        ctx: Context<SecureConfigInit>,
        fee_percentage: u16,
    ) -> Result<()> {
        msg!("✓ Initializing protocol config");
        
        let config = &mut ctx.accounts.config;
        
        // ✅ init constraint prevents re-initialization
        // ✅ Additional validation for config values
        require!(
            fee_percentage <= 1000,  // Max 10%
            ErrorCode::FeeTooHigh
        );
        
        config.admin = ctx.accounts.admin.key();
        config.fee_percentage = fee_percentage;
        config.is_active = true;
        config.version = 1;
        
        msg!("Config initialized with fee: {}%", fee_percentage as f64 / 100.0);
        
        Ok(())
    }

    /// ✅ SECURE: Update Config (Separate from Init)
    /// 
    /// Updates can only happen on initialized configs by admin.
    pub fn update_config(
        ctx: Context<SecureConfigUpdate>,
        new_fee: u16,
    ) -> Result<()> {
        msg!("✓ Updating config (not re-initializing)");
        
        let config = &mut ctx.accounts.config;
        
        // ✅ Validate caller is admin
        require_keys_eq!(
            config.admin,
            ctx.accounts.admin.key(),
            ErrorCode::Unauthorized
        );
        
        // ✅ Validate new values
        require!(
            new_fee <= 1000,
            ErrorCode::FeeTooHigh
        );
        
        config.fee_percentage = new_fee;
        
        msg!("Config updated by admin");
        
        Ok(())
    }
}

#[derive(Accounts)]
pub struct SecureInit<'info> {
    /// ✅ CRITICAL PROTECTION: init constraint
    /// 
    /// This ensures:
    /// - Account doesn't already exist (has discriminator)
    /// - Proper size allocation
    /// - Discriminator written automatically
    /// - Future re-init attempts fail
    #[account(
        init,
        payer = payer,
        space = 8 + Vault::INIT_SPACE
    )]
    pub vault: Account<'info, Vault>,
    
    #[account(mut)]
    pub payer: Signer<'info>,
    
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct SecureUpdate<'info> {
    /// ✅ mut without init - safe for updates
    /// Account<'info, Vault> ensures account is initialized
    /// (has correct discriminator)
    #[account(mut)]
    pub vault: Account<'info, Vault>,
    
    pub owner: Signer<'info>,
}

#[derive(Accounts)]
pub struct SecureFlagInit<'info> {
    /// ✅ mut for initialization with manual flag check
    #[account(mut)]
    pub user_account: Account<'info, UserAccount>,
    
    pub authority: Signer<'info>,
}

#[derive(Accounts)]
pub struct SecurePDAInit<'info> {
    /// ✅ PDA with init - one-time creation guaranteed
    #[account(
        init,
        payer = user,
        space = 8 + UserPDA::INIT_SPACE,
        seeds = [b"user", user.key().as_ref()],
        bump
    )]
    pub user_pda: Account<'info, UserPDA>,
    
    #[account(mut)]
    pub user: Signer<'info>,
    
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct SecureClose<'info> {
    /// ✅ close constraint properly closes account
    #[account(
        mut,
        close = owner
    )]
    pub vault: Account<'info, Vault>,
    
    #[account(mut)]
    pub owner: Signer<'info>,
}

#[derive(Accounts)]
pub struct SecureInitIfNeeded<'info> {
    /// ✅ init_if_needed with proper handling in instruction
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
pub struct SecureVersionedInit<'info> {
    #[account(
        init,
        payer = payer,
        space = 8 + VersionedAccount::INIT_SPACE
    )]
    pub versioned_account: Account<'info, VersionedAccount>,
    
    #[account(mut)]
    pub payer: Signer<'info>,
    
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct SecureMigration<'info> {
    #[account(mut)]
    pub versioned_account: Account<'info, VersionedAccount>,
    
    pub authority: Signer<'info>,
}

#[derive(Accounts)]
pub struct SecureConfigInit<'info> {
    #[account(
        init,
        payer = admin,
        space = 8 + Config::INIT_SPACE
    )]
    pub config: Account<'info, Config>,
    
    #[account(mut)]
    pub admin: Signer<'info>,
    
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct SecureConfigUpdate<'info> {
    #[account(mut)]
    pub config: Account<'info, Config>,
    
    pub admin: Signer<'info>,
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
pub struct UserAccount {
    pub is_initialized: bool,
    pub owner: Pubkey,
    pub balance: u64,
    pub last_update: i64,
}

#[account]
#[derive(InitSpace)]
pub struct UserPDA {
    pub owner: Pubkey,
    pub bump: u8,
    pub data: u64,
}

#[account]
#[derive(InitSpace)]
pub struct VersionedAccount {
    pub version: u8,
    pub owner: Pubkey,
    pub data: u64,
}

#[account]
#[derive(InitSpace)]
pub struct Config {
    pub admin: Pubkey,
    pub fee_percentage: u16,
    pub is_active: bool,
    pub version: u8,
}

#[error_code]
pub enum ErrorCode {
    #[msg("Account is already initialized")]
    AlreadyInitialized,
    
    #[msg("Unauthorized: caller is not the owner/admin")]
    Unauthorized,
    
    #[msg("Vault must be empty before closing")]
    VaultNotEmpty,
    
    #[msg("Arithmetic overflow or underflow")]
    ArithmeticOverflow,
    
    #[msg("Invalid version for this operation")]
    InvalidVersion,
    
    #[msg("Fee percentage too high (max 10%)")]
    FeeTooHigh,
}

// ═══════════════════════════════════════════════════════════════════════════
// EDUCATIONAL NOTES: INITIALIZATION PROTECTION STRATEGIES
// ═══════════════════════════════════════════════════════════════════════════
//
// STRATEGY 1: Use init Constraint (BEST PRACTICE) ⭐
//
// Pattern:
//   #[account(
//       init,
//       payer = payer,
//       space = 8 + MyAccount::INIT_SPACE
//   )]
//   pub my_account: Account<'info, MyAccount>
//
// Protection:
//   ✓ Anchor checks account doesn't have discriminator
//   ✓ Creates account with proper size
//   ✓ Writes 8-byte discriminator
//   ✓ Future calls fail (discriminator exists)
//
// When to use:
//   - ALWAYS for new accounts
//   - Default choice for initialization
//   - Most secure and simple
//
// STRATEGY 2: Manual Flag (When init Not Available)
//
// Pattern:
//   pub struct MyAccount {
//       pub is_initialized: bool,
//       // ... other fields
//   }
//   
//   require!(!account.is_initialized, ErrorCode::AlreadyInitialized);
//   account.is_initialized = true;
//
// Protection:
//   ✓ Explicit flag check
//   ✓ Clear initialization state
//
// When to use:
//   - When you can't use init constraint
//   - Legacy code migration
//   - Additional validation needed
//
// CRITICAL: Check flag BEFORE any writes!
//
// STRATEGY 3: Version-Based Protection
//
// Pattern:
//   pub version: u8,
//   
//   require_eq!(account.version, 0, ErrorCode::AlreadyInitialized);
//   account.version = 1;
//
// Protection:
//   ✓ Guards initialization
//   ✓ Enables migrations
//   ✓ Clear version tracking
//
// When to use:
//   - Upgradeable account structures
//   - Need migration paths
//   - Multi-version support
//
// STRATEGY 4: PDA with Seeds (Implicit Protection)
//
// Pattern:
//   #[account(
//       init,
//       seeds = [b"prefix", user.key().as_ref()],
//       bump
//   )]
//   pub pda: Account<'info, MyPDA>
//
// Protection:
//   ✓ Same seeds = same address
//   ✓ init fails if already exists
//   ✓ Deterministic addressing
//
// When to use:
//   - User-specific accounts
//   - Singleton patterns
//   - Deterministic addressing needed
//
// STRATEGY 5: Close and Recreate
//
// Pattern:
//   // Close old account
//   #[account(mut, close = destination)]
//   pub old_account: Account<'info, T>
//   
//   // Then can init new account at different address
//
// Protection:
//   ✓ Explicit lifecycle
//   ✓ Clean state reset
//   ✓ Recovers rent
//
// When to use:
//   - Account needs fresh start
//   - Migrating to new structure
//   - Recovering from bad state
//
// ANCHOR'S DISCRIMINATOR IN DETAIL:
//
// What it is:
//   - 8 bytes at account offset 0
//   - Hash of "account:TypeName"
//   - Unique per account type
//
// How it works:
//   On init:
//     1. Check offset 0-8 is all zeros
//     2. If not zeros: Error (discriminator exists)
//     3. If zeros: Write discriminator
//     4. Write account data after discriminator
//
//   On access:
//     1. Read bytes 0-8
//     2. Compare to expected discriminator
//     3. If match: Deserialize rest
//     4. If mismatch: Error
//
// Protection:
//   ✓ Prevents re-initialization
//   ✓ Prevents type confusion
//   ✓ Ensures account initialized
//
// INIT VS INIT_IF_NEEDED:
//
// init:
//   - Fails if account exists
//   - Safe for initialization
//   - Use by default
//
// init_if_needed:
//   - Creates if doesn't exist
//   - Does nothing if exists
//   - DANGEROUS if you assume fresh!
//
// Safe init_if_needed usage:
//   if account.some_field == default_value {
//       // First init
//   } else {
//       // Already exists
//   }
//
// Unsafe init_if_needed:
//   account.field = value;  // ⚠️ Overwrites if exists!
//
// SEPARATE INIT FROM UPDATE:
//
// Best practice structure:
//
//   pub fn initialize(...) {
//       // Uses #[account(init, ...)]
//       // One-time setup
//   }
//   
//   pub fn update(...) {
//       // Uses #[account(mut)]
//       // Requires initialized account
//   }
//
// Benefits:
//   ✓ Clear separation of concerns
//   ✓ Impossible to confuse init with update
//   ✓ Type system enforces initialization
//
// MIGRATION PATTERNS:
//
// Pattern: Version-based migration
//
//   pub fn initialize_v1(...) {
//       account.version = 1;
//       // v1 fields
//   }
//   
//   pub fn migrate_to_v2(...) {
//       require_eq!(account.version, 1, ...);
//       account.version = 2;
//       // Add v2 fields, transform data
//   }
//   
//   pub fn migrate_to_v3(...) {
//       require_eq!(account.version, 2, ...);
//       account.version = 3;
//       // Add v3 fields
//   }
//
// Each migration:
//   ✓ Validates current version
//   ✓ Increments version
//   ✓ Can only run once
//
// TESTING INITIALIZATION:
//
// Essential test cases:
//
//   1. Initialize succeeds first time
//   2. Second init fails
//   3. State unchanged after failed re-init
//   4. Error message is clear
//   5. Update works after init
//   6. Update fails before init
//
// Example test:
// ```typescript
// describe("initialization", () => {
//   it("prevents re-initialization", async () => {
//     // First init
//     await program.methods
//       .initialize(owner)
//       .accounts({ ... })
//       .rpc();
//     
//     // Attempt second init
//     try {
//       await program.methods
//         .initialize(attacker)
//         .accounts({ ... })
//         .rpc();
//       
//       expect.fail("Should reject");
//     } catch (err) {
//       expect(err).to.exist;
//     }
//     
//     // Verify owner unchanged
//     const account = await program.account.vault.fetch(addr);
//     expect(account.owner.toString()).to.equal(owner.toString());
//   });
// });
// ```
//
// CODE REVIEW CHECKLIST:
//
// For initialization functions:
//   ☐ Uses init constraint?
//   ☐ Or has manual flag/version check?
//   ☐ Flag checked BEFORE any writes?
//   ☐ Separate update function exists?
//   ☐ Tests verify re-init fails?
//   ☐ Error messages clear?
//
// For update functions:
//   ☐ Requires initialized account?
//   ☐ Validates ownership/authority?
//   ☐ Cannot be used for init?
//
// COMMON MISTAKES:
//
// ✗ Using mut without init for first-time setup
// ✗ Setting flag but not checking it
// ✗ Checking flag after writing data
// ✗ init_if_needed with unconditional writes
// ✗ No separation between init and update
// ✗ Missing re-initialization tests
//
// REMEMBER:
// Initialization is NOT automatic in Solana. Use Anchor's init constraint
// for automatic protection via discriminator, or implement manual checks.
// ALWAYS separate initialization from updates, and ALWAYS test that
// re-initialization fails. Account takeover is prevented through proper
// initialization guards!
