use anchor_lang::prelude::*;
use anchor_spl::token::{self, Token, TokenAccount, Transfer};

declare_id!("DelegVu1nerrrrrrrrrrrrrrrrrrrrrrrrrrrrrrr");

#[program]
pub mod delegate_vulnerable {
    use super::*;

    /// ❌ VULNERABLE: Delegate Authority Confusion
    /// 
    /// This function only checks if the signer is the token account OWNER,
    /// but ignores the existence of DELEGATE authority. In SPL Token, both
    /// owner AND delegate can transfer tokens!
    /// 
    /// ATTACK SCENARIO:
    /// 1. User approves 100 tokens to DApp for trading
    /// 2. User later stakes 10,000 tokens in this protocol
    /// 3. Protocol checks: user is owner ✓ (passes)
    /// 4. DApp still has delegate approval from step 1
    /// 5. DApp uses delegate authority to drain 100 tokens from staked amount
    /// 6. User loses tokens they thought were "safely" staked
    /// 
    /// REAL-WORLD IMPACT: Multiple NFT marketplaces exploited via delegate bypass
    pub fn stake_tokens(
        ctx: Context<VulnerableStake>,
        amount: u64,
    ) -> Result<()> {
        msg!("⚠️ DANGER: Staking without checking delegate authority");
        
        let token_account = &ctx.accounts.user_token_account;
        
        // ❌ CRITICAL VULNERABILITY: Only checks owner!
        require_keys_eq!(
            token_account.owner,
            ctx.accounts.user.key(),
            ErrorCode::Unauthorized
        );
        
        msg!("✓ Owner check passed");
        
        // ⚠️ PROBLEM: We never checked if delegate exists!
        // Even though user is the owner, if there's an active delegate,
        // that delegate can ALSO transfer these tokens
        
        msg!("Token account owner: {}", token_account.owner);
        msg!("Delegate: {:?}", token_account.delegate);
        msg!("Delegated amount: {}", token_account.delegated_amount);
        
        // ⚠️ If delegate exists with delegated_amount > 0,
        // they can transfer tokens even though we "locked" them by staking
        
        // Transfer tokens to stake vault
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
        
        msg!("Tokens staked (but delegate can still access them!)");
        Ok(())
    }

    /// ❌ VULNERABLE: NFT Custody without Delegate Check
    /// 
    /// NFT marketplace or custody program that doesn't check for delegates.
    /// Attacker can list NFT, get delegate approval, then sell NFT elsewhere.
    pub fn take_nft_custody(
        ctx: Context<VulnerableNftCustody>,
    ) -> Result<()> {
        msg!("⚠️ DANGER: Taking NFT custody without delegate verification");
        
        let nft_account = &ctx.accounts.nft_token_account;
        
        // ❌ Only verifies owner, not delegate
        require_keys_eq!(
            nft_account.owner,
            ctx.accounts.user.key(),
            ErrorCode::Unauthorized
        );
        
        // Verify it's actually an NFT (amount = 1)
        require_eq!(
            nft_account.amount,
            1,
            ErrorCode::InvalidNFT
        );
        
        msg!("✓ NFT ownership verified");
        
        // ⚠️ PROBLEM: Delegate might exist!
        // If user gave delegate approval to another marketplace,
        // that marketplace can still transfer the NFT even though
        // we think we have custody
        
        msg!("Taking NFT into custody...");
        msg!("Delegate status: {:?}", nft_account.delegate);
        msg!("This NFT might not actually be in our exclusive custody!");
        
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
        
        msg!("NFT in custody (but delegate might sell it elsewhere!)");
        Ok(())
    }

    /// ❌ VULNERABLE: Escrow Service with Delegate Bypass
    /// 
    /// Escrow that locks tokens but doesn't check for active delegates.
    /// Delegate can drain tokens even during escrow period.
    pub fn create_escrow(
        ctx: Context<VulnerableEscrow>,
        amount: u64,
        release_time: i64,
    ) -> Result<()> {
        msg!("⚠️ Creating escrow without delegate protection");
        
        let user_token = &ctx.accounts.user_token_account;
        
        // ❌ Checks owner only
        require_keys_eq!(
            user_token.owner,
            ctx.accounts.user.key(),
            ErrorCode::Unauthorized
        );
        
        require!(
            user_token.amount >= amount,
            ErrorCode::InsufficientBalance
        );
        
        msg!("✓ User owns tokens and has sufficient balance");
        
        // ⚠️ VULNERABILITY: Active delegate can bypass escrow!
        // User locks 1000 tokens in escrow
        // But if delegate exists with 500 delegated_amount,
        // delegate can still transfer 500 tokens during escrow period
        
        msg!("Delegate info - NOT CHECKED:");
        msg!("  Delegate: {:?}", user_token.delegate);
        msg!("  Delegated amount: {}", user_token.delegated_amount);
        
        // Create escrow account
        let escrow = &mut ctx.accounts.escrow_account;
        escrow.owner = ctx.accounts.user.key();
        escrow.amount = amount;
        escrow.release_time = release_time;
        escrow.is_active = true;
        
        msg!("Escrow created, tokens 'locked' (but delegate can still act!)");
        Ok(())
    }

    /// ❌ VULNERABLE: Conditional Transfer Based on Owner-Only Check
    /// 
    /// Business logic that makes decisions based on ownership,
    /// not considering delegate authority.
    pub fn premium_transfer(
        ctx: Context<VulnerablePremium>,
        amount: u64,
    ) -> Result<()> {
        msg!("⚠️ Premium transfer without full authority verification");
        
        let token_account = &ctx.accounts.token_account;
        
        // ❌ Only checks if specific address is owner
        // Use case: "Only premium members can transfer large amounts"
        require_keys_eq!(
            token_account.owner,
            ctx.accounts.premium_member.key(),
            ErrorCode::NotPremiumMember
        );
        
        require!(
            amount <= 10000,
            ErrorCode::AmountTooLarge
        );
        
        msg!("✓ Premium member verified");
        
        // ⚠️ PROBLEM: Delegate can bypass premium member restriction!
        // If premium member gave delegate approval to non-premium account,
        // that non-premium account can transfer using delegate authority
        
        msg!("Processing premium transfer...");
        msg!("(Delegate could bypass premium requirements!)");
        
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
        
        Ok(())
    }
}

#[derive(Accounts)]
pub struct VulnerableStake<'info> {
    /// CHECK: ❌ Should check delegate status but doesn't
    #[account(mut)]
    pub user_token_account: Account<'info, TokenAccount>,
    
    /// CHECK: Stake vault
    #[account(mut)]
    pub stake_vault: Account<'info, TokenAccount>,
    
    pub user: Signer<'info>,
    
    pub token_program: Program<'info, Token>,
}

#[derive(Accounts)]
pub struct VulnerableNftCustody<'info> {
    /// CHECK: ❌ NFT account - should verify no active delegate
    #[account(mut)]
    pub nft_token_account: Account<'info, TokenAccount>,
    
    /// CHECK: Custody vault
    #[account(mut)]
    pub custody_vault: Account<'info, TokenAccount>,
    
    pub user: Signer<'info>,
    
    pub token_program: Program<'info, Token>,
}

#[derive(Accounts)]
pub struct VulnerableEscrow<'info> {
    /// CHECK: ❌ User token account - delegate not checked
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
pub struct VulnerablePremium<'info> {
    /// CHECK: ❌ Token account - delegate can bypass premium restrictions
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

#[error_code]
pub enum ErrorCode {
    #[msg("Unauthorized: caller is not the owner")]
    Unauthorized,
    
    #[msg("Invalid NFT: amount must be 1")]
    InvalidNFT,
    
    #[msg("Insufficient balance")]
    InsufficientBalance,
    
    #[msg("Not a premium member")]
    NotPremiumMember,
    
    #[msg("Amount too large for this operation")]
    AmountTooLarge,
}

// ═══════════════════════════════════════════════════════════════════════════
// EDUCATIONAL NOTES: UNDERSTANDING SPL TOKEN DELEGATE AUTHORITY
// ═══════════════════════════════════════════════════════════════════════════
//
// SPL TOKEN'S DUAL AUTHORITY MODEL:
//
// TokenAccount {
//     owner: Pubkey,              // Full authority over account
//     delegate: COption<Pubkey>,  // Optional partial authority
//     delegated_amount: u64,      // How much delegate can transfer
//     amount: u64,                // Total tokens in account
// }
//
// AUTHORITY CAPABILITIES:
//
// OWNER can:
//   ✓ Transfer ANY amount of tokens
//   ✓ Close the token account
//   ✓ Burn tokens
//   ✓ Set/change delegate
//   ✓ Revoke delegate
//   ✓ Everything
//
// DELEGATE can:
//   ✓ Transfer up to delegated_amount
//   ✓ Burn up to delegated_amount
//   ✗ Cannot close account
//   ✗ Cannot change owner
//   ✗ Cannot change delegate
//
// THE VULNERABILITY:
//
// When you check ONLY owner:
//   require_keys_eq!(token_account.owner, expected_owner, ...);
//
// You're saying: "Expected owner is the ONLY one who can transfer"
// But this is WRONG! Delegate can ALSO transfer (up to delegated_amount)
//
// REAL-WORLD ATTACK SCENARIOS:
//
// Scenario 1: Staking Protocol
//   1. User approves 100 tokens to DApp A (delegate)
//   2. User stakes 10,000 tokens in Protocol B
//   3. Protocol B checks: user is owner ✓
//   4. User thinks tokens are "locked" in staking
//   5. DApp A still has 100 token delegate approval
//   6. DApp A drains 100 tokens from "staked" amount
//   7. User loses tokens they thought were safe
//
// Scenario 2: NFT Marketplace
//   1. User lists NFT on Marketplace A (gets delegate)
//   2. User decides to use Marketplace B instead
//   3. User lists same NFT on Marketplace B
//   4. Marketplace B checks: user is owner ✓
//   5. Both marketplaces think they have exclusive rights
//   6. Marketplace A sells NFT using delegate authority
//   7. Marketplace B's buyer gets nothing
//   8. Fraud and disputes
//
// Scenario 3: Escrow Service
//   1. User creates escrow for 1000 tokens
//   2. Escrow checks: user is owner ✓
//   3. User has existing delegate approval for 500 tokens
//   4. Delegate transfers 500 tokens during escrow period
//   5. Escrow releases 500 tokens at end
//   6. User gets only 500 instead of 1000
//
// HOW DELEGATE AUTHORITY WORKS:
//
// Setting delegate:
//   spl_token::approve(
//       token_account,
//       delegate_pubkey,
//       owner,
//       amount  // delegated_amount
//   )
//
// Result:
//   token_account.delegate = Some(delegate_pubkey)
//   token_account.delegated_amount = amount
//
// Delegate transferring:
//   spl_token::transfer(
//       from: token_account,
//       to: destination,
//       authority: delegate_pubkey,  // ⚠️ Using DELEGATE, not owner!
//       amount
//   )
//
// Conditions:
//   - amount <= delegated_amount
//   - delegate signature required
//   - delegated_amount decreases by amount transferred
//
// REVOKING DELEGATE:
//
// spl_token::revoke(token_account, owner)
//
// Result:
//   token_account.delegated_amount = 0
//   token_account.delegate = ??? (might be Some or None!)
//
// ⚠️ CRITICAL QUIRK: After revoke, delegate field might STILL contain
// the pubkey even though delegated_amount = 0. This is why you must
// check BOTH fields!
//
// CHECKING PATTERNS (all inadequate):
//
// ❌ WRONG: Check owner only
//    require_keys_eq!(token_account.owner, expected, ...);
//    // Delegate can still act!
//
// ❌ WRONG: Check delegate is None only
//    require!(token_account.delegate.is_none(), ...);
//    // delegated_amount might still be > 0!
//
// ❌ WRONG: Check delegated_amount only
//    require_eq!(token_account.delegated_amount, 0, ...);
//    // Delegate field might still have pubkey (confusing state)
//
// ✓ CORRECT: Check both (see secure version)
//    require!(
//        token_account.delegate.is_none() || 
//        token_account.delegated_amount == 0,
//        ErrorCode::ActiveDelegate
//    );
//
// WHY DEVELOPERS MISS THIS:
//
// 1. Coming from EVM:
//    - In ERC-20, approve() gives spending allowance
//    - But actual transfer still requires owner signature
//    - SPL Token is different: delegate can transfer INDEPENDENTLY
//
// 2. Misunderstanding "owner":
//    - Think "owner" means "only authority"
//    - Don't realize delegate is SEPARATE authority channel
//
// 3. Documentation focus:
//    - Most tutorials show owner-based transfers
//    - Delegate authority is "advanced" feature
//    - Easy to overlook in simple examples
//
// 4. Testing gaps:
//    - Tests use owner for transfers
//    - Don't test delegate scenarios
//    - Vulnerability not discovered until production
//
// DETECTION IN CODE REVIEW:
//
// Red flags:
//   ⚠️ Only checking token_account.owner
//   ⚠️ No mention of "delegate" in validation logic
//   ⚠️ Comments saying "owner-only" without delegate consideration
//   ⚠️ No tests with delegate approvals
//
// IMPACTS BY USE CASE:
//
// Staking/Locking:
//   - HIGH risk: Users expect tokens to be locked
//   - Delegate can bypass lock
//   - Loss of funds
//
// NFT Custody/Marketplace:
//   - HIGH risk: Double-spending possible
//   - Marketplace fraud
//   - Legal liability
//
// Escrow:
//   - HIGH risk: Escrow guarantees broken
//   - Fund disputes
//   - Protocol reputation damage
//
// Permission Systems:
//   - MEDIUM risk: Access control bypass
//   - Unauthorized operations
//   - Privilege escalation
//
// REMEMBER:
// SPL Token has TWO authority types. Always account for BOTH owner
// AND delegate when implementing access control or custody logic.
