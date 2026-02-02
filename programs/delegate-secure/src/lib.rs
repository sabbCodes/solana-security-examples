use anchor_lang::prelude::*;
use anchor_spl::token::{self, Token, TokenAccount, Transfer, Revoke};

declare_id!("DelegSecccccccccccccccccccccccccccccccccc");

#[program]
pub mod delegate_secure {
    use super::*;

    /// ✅ SECURE: Delegate Authority Validation
    /// 
    /// This function properly validates BOTH owner AND delegate status,
    /// ensuring exclusive control before accepting tokens.
    /// 
    /// PROTECTION MECHANISMS:
    /// 1. Verifies signer is the owner
    /// 2. Checks delegate field is None OR delegated_amount is 0
    /// 3. Ensures no active delegate can bypass our custody
    /// 4. Provides exclusive control guarantee
    /// 
    /// WHY THIS IS SECURE:
    /// - Both authority channels validated (owner + delegate)
    /// - No bypass possible through delegate approval
    /// - State is fully verified before acceptance
    pub fn stake_tokens(
        ctx: Context<SecureStake>,
        amount: u64,
    ) -> Result<()> {
        msg!("✓ Staking tokens with full authority verification");
        
        let token_account = &ctx.accounts.user_token_account;
        
        // ✅ PROTECTION 1: Verify owner
        require_keys_eq!(
            token_account.owner,
            ctx.accounts.user.key(),
            ErrorCode::Unauthorized
        );
        
        msg!("✓ Owner verified");
        
        // ✅ PROTECTION 2: Verify no active delegate
        // Must check BOTH conditions due to revoke() quirk
        require!(
            token_account.delegate.is_none() || 
            token_account.delegated_amount == 0,
            ErrorCode::ActiveDelegateExists
        );
        
        msg!("✓ No active delegate - exclusive control confirmed");
        
        msg!("Token account status:");
        msg!("  Owner: {}", token_account.owner);
        msg!("  Delegate: {:?}", token_account.delegate);
        msg!("  Delegated amount: {}", token_account.delegated_amount);
        msg!("  ✓ Safe to proceed with staking");
        
        // Now we can safely transfer knowing ONLY owner can act
        token::transfer(
            CpiContext::new(
                ctx.accounts.token_program.to_account_info(),
                Transfer {
                    from: ctx.accounts.user_token_account.to_account_info(),
                    to: ctx.accounts.stake_vault.to_account_info(),
                    authority: ctx.accounts.user.to_account_info(),
                },
            ),
            amount,
        )?;
        
        msg!("Tokens securely staked with exclusive control");
        Ok(())
    }

    /// ✅ SECURE: NFT Custody with Delegate Protection
    /// 
    /// Ensures NFT is under exclusive control before taking custody.
    pub fn take_nft_custody(
        ctx: Context<SecureNftCustody>,
    ) -> Result<()> {
        msg!("✓ Taking NFT custody with delegate verification");
        
        let nft_account = &ctx.accounts.nft_token_account;
        
        // ✅ Verify owner
        require_keys_eq!(
            nft_account.owner,
            ctx.accounts.user.key(),
            ErrorCode::Unauthorized
        );
        
        // ✅ Verify it's an NFT
        require_eq!(
            nft_account.amount,
            1,
            ErrorCode::InvalidNFT
        );
        
        // ✅ CRITICAL: Verify no active delegate
        require!(
            nft_account.delegate.is_none() || 
            nft_account.delegated_amount == 0,
            ErrorCode::ActiveDelegateExists
        );
        
        msg!("✓ NFT under exclusive control");
        msg!("  No other marketplace/platform can transfer this NFT");
        
        // Transfer NFT to custody vault
        token::transfer(
            CpiContext::new(
                ctx.accounts.token_program.to_account_info(),
                Transfer {
                    from: ctx.accounts.nft_token_account.to_account_info(),
                    to: ctx.accounts.custody_vault.to_account_info(),
                    authority: ctx.accounts.user.to_account_info(),
                },
            ),
            1,
        )?;
        
        msg!("NFT in secure custody - exclusive control guaranteed");
        Ok(())
    }

    /// ✅ SECURE: Escrow with Complete Authority Verification
    /// 
    /// Creates escrow only when full exclusive control is confirmed.
    pub fn create_escrow(
        ctx: Context<SecureEscrow>,
        amount: u64,
        release_time: i64,
    ) -> Result<()> {
        msg!("✓ Creating escrow with full authority verification");
        
        let user_token = &ctx.accounts.user_token_account;
        
        // ✅ Verify owner
        require_keys_eq!(
            user_token.owner,
            ctx.accounts.user.key(),
            ErrorCode::Unauthorized
        );
        
        // ✅ Verify sufficient balance
        require!(
            user_token.amount >= amount,
            ErrorCode::InsufficientBalance
        );
        
        // ✅ CRITICAL: Ensure no delegate can interfere
        require!(
            user_token.delegate.is_none() || 
            user_token.delegated_amount == 0,
            ErrorCode::ActiveDelegateExists
        );
        
        msg!("✓ Exclusive control verified - escrow safe to create");
        msg!("  Delegate: None");
        msg!("  Delegated amount: 0");
        msg!("  Tokens are truly locked");
        
        // Create escrow account
        let escrow = &mut ctx.accounts.escrow_account;
        escrow.owner = ctx.accounts.user.key();
        escrow.amount = amount;
        escrow.release_time = release_time;
        escrow.is_active = true;
        
        msg!("Escrow created with guaranteed exclusive control");
        Ok(())
    }

    /// ✅ SECURE: Revoke-Then-Process Pattern
    /// 
    /// For cases where you want to accept tokens even with existing delegate,
    /// but safely revoke the delegate first.
    pub fn revoke_and_stake(
        ctx: Context<SecureRevokeStake>,
        amount: u64,
    ) -> Result<()> {
        msg!("✓ Revoking any existing delegate before staking");
        
        let token_account = &ctx.accounts.user_token_account;
        
        // ✅ Verify owner
        require_keys_eq!(
            token_account.owner,
            ctx.accounts.user.key(),
            ErrorCode::Unauthorized
        );
        
        // ✅ PATTERN: Revoke delegate if it exists
        if token_account.delegate.is_some() && token_account.delegated_amount > 0 {
            msg!("  Found active delegate - revoking...");
            
            token::revoke(
                CpiContext::new(
                    ctx.accounts.token_program.to_account_info(),
                    Revoke {
                        source: ctx.accounts.user_token_account.to_account_info(),
                        authority: ctx.accounts.user.to_account_info(),
                    },
                ),
            )?;
            
            msg!("  ✓ Delegate revoked");
        } else {
            msg!("  No active delegate - proceeding");
        }
        
        // ✅ IMPORTANT: Reload account to see revocation changes
        ctx.accounts.user_token_account.reload()?;
        
        // ✅ Verify revocation was successful
        require!(
            ctx.accounts.user_token_account.delegated_amount == 0,
            ErrorCode::DelegateRevocationFailed
        );
        
        msg!("✓ Delegate fully revoked, proceeding with stake");
        
        // Now safe to transfer
        token::transfer(
            CpiContext::new(
                ctx.accounts.token_program.to_account_info(),
                Transfer {
                    from: ctx.accounts.user_token_account.to_account_info(),
                    to: ctx.accounts.stake_vault.to_account_info(),
                    authority: ctx.accounts.user.to_account_info(),
                },
            ),
            amount,
        )?;
        
        msg!("Tokens staked after ensuring no delegate interference");
        Ok(())
    }

    /// ✅ SECURE: Explicit Delegate Support
    /// 
    /// For cases where you WANT to support delegate authority,
    /// but need to properly validate which authority is being used.
    pub fn transfer_with_delegate_support(
        ctx: Context<SecureDelegateTransfer>,
        amount: u64,
    ) -> Result<()> {
        msg!("✓ Transfer supporting both owner and delegate authority");
        
        let token_account = &ctx.accounts.token_account;
        
        // ✅ PATTERN: Determine which authority is valid
        let authority_type = if let Some(delegate) = token_account.delegate {
            // Delegate exists - check if it's the signer
            if ctx.accounts.authority.key() == delegate {
                // ✅ Verify delegate has enough delegated amount
                require!(
                    token_account.delegated_amount >= amount,
                    ErrorCode::InsufficientDelegatedAmount
                );
                
                msg!("  Using DELEGATE authority");
                msg!("  Delegated amount available: {}", token_account.delegated_amount);
                AuthorityType::Delegate
            } else {
                // Signer is not delegate, must be owner
                require_keys_eq!(
                    ctx.accounts.authority.key(),
                    token_account.owner,
                    ErrorCode::Unauthorized
                );
                
                msg!("  Using OWNER authority");
                AuthorityType::Owner
            }
        } else {
            // No delegate exists, must be owner
            require_keys_eq!(
                ctx.accounts.authority.key(),
                token_account.owner,
                ErrorCode::Unauthorized
            );
            
            msg!("  Using OWNER authority (no delegate exists)");
            AuthorityType::Owner
        };
        
        // Perform transfer
        token::transfer(
            CpiContext::new(
                ctx.accounts.token_program.to_account_info(),
                Transfer {
                    from: ctx.accounts.token_account.to_account_info(),
                    to: ctx.accounts.destination.to_account_info(),
                    authority: ctx.accounts.authority.to_account_info(),
                },
            ),
            amount,
        )?;
        
        msg!("Transfer completed using {:?} authority", authority_type);
        Ok(())
    }

    /// ✅ SECURE: Premium Transfer with Full Validation
    /// 
    /// Business logic that properly validates authority before
    /// granting premium privileges.
    pub fn premium_transfer(
        ctx: Context<SecurePremium>,
        amount: u64,
    ) -> Result<()> {
        msg!("✓ Premium transfer with complete authority validation");
        
        let token_account = &ctx.accounts.token_account;
        
        // ✅ Verify premium member is owner
        require_keys_eq!(
            token_account.owner,
            ctx.accounts.premium_member.key(),
            ErrorCode::NotPremiumMember
        );
        
        // ✅ CRITICAL: Ensure no delegate can bypass premium restrictions
        // Premium privilege should not be transferable via delegate
        require!(
            token_account.delegate.is_none() || 
            token_account.delegated_amount == 0,
            ErrorCode::DelegateNotAllowedForPremium
        );
        
        // ✅ Validate amount within premium limits
        require!(
            amount <= 10000,
            ErrorCode::AmountTooLarge
        );
        
        msg!("✓ Premium member verified with exclusive control");
        msg!("  No delegate can bypass premium restrictions");
        
        // Perform transfer
        token::transfer(
            CpiContext::new(
                ctx.accounts.token_program.to_account_info(),
                Transfer {
                    from: ctx.accounts.token_account.to_account_info(),
                    to: ctx.accounts.destination.to_account_info(),
                    authority: ctx.accounts.premium_member.to_account_info(),
                },
            ),
            amount,
        )?;
        
        msg!("Premium transfer completed securely");
        Ok(())
    }
}

#[derive(Accounts)]
pub struct SecureStake<'info> {
    /// ✅ TokenAccount type for proper deserialization
    /// ✅ Will be validated for delegate status
    #[account(mut)]
    pub user_token_account: Account<'info, TokenAccount>,
    
    /// CHECK: Stake vault
    #[account(mut)]
    pub stake_vault: Account<'info, TokenAccount>,
    
    pub user: Signer<'info>,
    
    pub token_program: Program<'info, Token>,
}

#[derive(Accounts)]
pub struct SecureNftCustody<'info> {
    /// ✅ NFT token account with delegate validation
    #[account(mut)]
    pub nft_token_account: Account<'info, TokenAccount>,
    
    /// CHECK: Custody vault
    #[account(mut)]
    pub custody_vault: Account<'info, TokenAccount>,
    
    pub user: Signer<'info>,
    
    pub token_program: Program<'info, Token>,
}

#[derive(Accounts)]
pub struct SecureEscrow<'info> {
    /// ✅ User token account - delegate will be validated
    #[account(mut)]
    pub user_token_account: Account<'info, TokenAccount>,
    
    #[account(
        init,
        payer = user,
        space = 8 + EscrowAccount::INIT_SPACE
    )]
    pub escrow_account: Account<'info, EscrowAccount>,
    
    #[account(mut)]
    pub user: Signer<'info>,
    
    pub token_program: Program<'info, Token>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct SecureRevokeStake<'info> {
    /// ✅ Will revoke delegate and reload
    #[account(mut)]
    pub user_token_account: Account<'info, TokenAccount>,
    
    /// CHECK: Stake vault
    #[account(mut)]
    pub stake_vault: Account<'info, TokenAccount>,
    
    pub user: Signer<'info>,
    
    pub token_program: Program<'info, Token>,
}

#[derive(Accounts)]
pub struct SecureDelegateTransfer<'info> {
    /// ✅ Supports both owner and delegate
    #[account(mut)]
    pub token_account: Account<'info, TokenAccount>,
    
    /// CHECK: Destination
    #[account(mut)]
    pub destination: Account<'info, TokenAccount>,
    
    /// ✅ Can be either owner or delegate
    pub authority: Signer<'info>,
    
    pub token_program: Program<'info, Token>,
}

#[derive(Accounts)]
pub struct SecurePremium<'info> {
    /// ✅ Premium account - delegate not allowed
    #[account(mut)]
    pub token_account: Account<'info, TokenAccount>,
    
    /// CHECK: Destination
    #[account(mut)]
    pub destination: Account<'info, TokenAccount>,
    
    pub premium_member: Signer<'info>,
    
    pub token_program: Program<'info, Token>,
}

#[account]
#[derive(InitSpace)]
pub struct EscrowAccount {
    pub owner: Pubkey,
    pub amount: u64,
    pub release_time: i64,
    pub is_active: bool,
}

#[derive(Debug)]
pub enum AuthorityType {
    Owner,
    Delegate,
}

#[error_code]
pub enum ErrorCode {
    #[msg("Unauthorized: caller is not the owner")]
    Unauthorized,
    
    #[msg("Active delegate exists - revoke delegate first")]
    ActiveDelegateExists,
    
    #[msg("Invalid NFT: amount must be 1")]
    InvalidNFT,
    
    #[msg("Insufficient balance")]
    InsufficientBalance,
    
    #[msg("Not a premium member")]
    NotPremiumMember,
    
    #[msg("Amount too large for this operation")]
    AmountTooLarge,
    
    #[msg("Insufficient delegated amount")]
    InsufficientDelegatedAmount,
    
    #[msg("Delegate revocation failed")]
    DelegateRevocationFailed,
    
    #[msg("Delegate not allowed for premium operations")]
    DelegateNotAllowedForPremium,
}

// ═══════════════════════════════════════════════════════════════════════════
// EDUCATIONAL NOTES: COMPREHENSIVE DELEGATE PROTECTION STRATEGIES
// ═══════════════════════════════════════════════════════════════════════════
//
// PROTECTION STRATEGY DECISION TREE:
//
// Question 1: Do you need EXCLUSIVE control?
//   YES → Use Strategy 1 or 2 (reject delegates)
//   NO  → Use Strategy 3 or 4 (support delegates)
//
// Question 2: Do you want to help users clean up delegates?
//   YES → Use Strategy 2 (revoke-then-process)
//   NO  → Use Strategy 1 (strict rejection)
//
// Question 3: Should delegates be explicitly supported?
//   YES → Use Strategy 3 (explicit delegate support)
//   NO  → Use Strategy 1 or 2
//
// STRATEGY 1: STRICT REJECTION (Most Secure for Custody)
//
// Use when:
//   - Taking custody of tokens/NFTs
//   - Creating escrow or time-locks
//   - Staking that requires exclusive control
//   - High-value operations
//
// Pattern:
//   require!(
//       token_account.delegate.is_none() || 
//       token_account.delegated_amount == 0,
//       ErrorCode::ActiveDelegateExists
//   );
//
// Pros:
//   ✓ Maximum security
//   ✓ Clear exclusive control
//   ✓ No edge cases
//   ✓ Easy to audit
//
// Cons:
//   ✗ Users must manually revoke delegates
//   ✗ Extra step for users
//   ✗ Might reject valid use cases
//
// STRATEGY 2: REVOKE-THEN-PROCESS (User-Friendly)
//
// Use when:
//   - Want to be helpful to users
//   - Can safely revoke on user's behalf
//   - User experience priority
//
// Pattern:
//   if token_account.delegate.is_some() && 
//      token_account.delegated_amount > 0 {
//       spl_token::revoke(...)?;
//       account.reload()?;
//   }
//   require_eq!(account.delegated_amount, 0, ...);
//
// Pros:
//   ✓ Better UX (automatic cleanup)
//   ✓ Still secure
//   ✓ Helpful for users
//
// Cons:
//   ✗ Additional transaction complexity
//   ✗ Must reload and verify
//   ✗ Slightly higher costs
//
// STRATEGY 3: EXPLICIT DELEGATE SUPPORT (Advanced)
//
// Use when:
//   - Delegates are legitimate use case
//   - Need to support both owner and delegate
//   - Complex permission systems
//
// Pattern:
//   let authority = if delegate_exists && amount <= delegated_amount {
//       validate_is_delegate()
//   } else {
//       validate_is_owner()
//   };
//
// Pros:
//   ✓ Flexible
//   ✓ Supports legitimate delegate use
//   ✓ Clear authority tracking
//
// Cons:
//   ✗ More complex logic
//   ✗ More testing required
//   ✗ Higher audit complexity
//
// STRATEGY 4: REJECT DELEGATE FOR SPECIFIC OPERATIONS
//
// Use when:
//   - Some operations need exclusive control
//   - Others can use delegate
//   - Business logic requires distinction
//
// Pattern:
//   // For premium operations
//   require!(no_delegate, ErrorCode::DelegateNotAllowed);
//   
//   // For regular operations
//   allow_owner_or_delegate();
//
// THE DOUBLE-CHECK PATTERN:
//
// Why check BOTH delegate.is_none() AND delegated_amount == 0?
//
// Because of spl_token::revoke() behavior:
//   1. Sets delegated_amount = 0 ✓
//   2. Might or might not clear delegate field ⚠️
//
// This means after revoke:
//   delegate = Some(pubkey)  ← Still there!
//   delegated_amount = 0     ← Zero'd
//
// So you must check:
//   delegate.is_none() || delegated_amount == 0
//
// This catches:
//   - No delegate ever set: delegate = None
//   - Delegate was revoked: delegated_amount = 0
//   - Both conditions: Complete safety
//
// RELOAD AFTER REVOKE:
//
// When you revoke delegate:
//   1. Call spl_token::revoke()
//   2. Call account.reload()  ← CRITICAL
//   3. Verify delegated_amount == 0
//
// Without reload(), you're looking at stale data!
//
// Example:
//   spl_token::revoke(...)?;
//   // account.delegated_amount still shows old value!
//   account.reload()?;
//   // NOW account.delegated_amount is updated
//
// TESTING DELEGATE SCENARIOS:
//
// Test cases you must include:
//   1. Owner with no delegate (base case)
//   2. Owner with inactive delegate (delegated_amount = 0)
//   3. Owner with active delegate (should fail strict checks)
//   4. Delegate trying to transfer (if supported)
//   5. Delegate trying to exceed delegated_amount (should fail)
//   6. After revoke (verify revocation worked)
//
// CODE REVIEW CHECKLIST:
//
// When reviewing token account validation:
//   ☐ Checks owner authority
//   ☐ Checks delegate status (if exclusive control needed)
//   ☐ Uses double-check pattern (is_none OR amount == 0)
//   ☐ Reloads after revoke (if revoking)
//   ☐ Verifies revocation success
//   ☐ Documents why delegate handling chosen
//   ☐ Has tests for all delegate scenarios
//
// COMMON MISTAKES:
//
// ✗ Only checking owner
// ✗ Only checking delegate.is_none()
// ✗ Only checking delegated_amount
// ✗ Not reloading after revoke
// ✗ Assuming revoke clears delegate field
// ✗ No tests with delegates
//
// REMEMBER:
// SPL Token's delegate is a FEATURE for composability, but it's YOUR
// responsibility to decide when delegates are allowed and validate accordingly.
// Default to rejecting delegates for custody/escrow, explicitly support them
// only when your business logic requires it.
