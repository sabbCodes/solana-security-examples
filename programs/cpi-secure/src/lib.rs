use anchor_lang::prelude::*;
use anchor_spl::token::{self, Token, TokenAccount, Transfer};

declare_id!("Sec11111111111111111111111111111111111111111");

#[program]
pub mod secure_cpi {
    use super::*;

    /// ✅ SECURE: Properly validates program ID before CPI
    /// 
    /// This function uses Anchor's type system to ensure that only the legitimate
    /// SPL Token program can be invoked. The Program<'info, Token> type provides
    /// compile-time AND runtime guarantees.
    /// 
    /// PROTECTION MECHANISMS:
    /// 1. Program<'info, Token> validates program ID at runtime
    /// 2. Type system prevents passing wrong accounts at compile time
    /// 3. Anchor's CPI helpers add additional safety layers
    /// 
    /// WHY THIS IS SECURE:
    /// - If attacker passes wrong program, instruction fails immediately
    /// - No possibility of arbitrary code execution
    /// - Type-safe CPI with compile-time checks
    pub fn transfer_tokens(
        ctx: Context<SecureTransfer>,
        amount: u64,
    ) -> Result<()> {
        msg!("✓ Validating token program before CPI...");
        
        // ✅ PROTECTION: Program<'info, Token> already validated the program ID
        // Anchor checked: ctx.accounts.token_program.key() == anchor_spl::token::ID
        // If the check failed, we never reach this code
        
        // ✅ BEST PRACTICE: Use Anchor's CPI helpers instead of manual invoke
        // These helpers provide additional type safety and validation
        let cpi_context = CpiContext::new(
            ctx.accounts.token_program.to_account_info(),
            Transfer {
                from: ctx.accounts.from_token_account.to_account_info(),
                to: ctx.accounts.to_token_account.to_account_info(),
                authority: ctx.accounts.authority.to_account_info(),
            },
        );

        // ✅ This CPI is now guaranteed to invoke the real SPL Token program
        // No possibility of arbitrary program execution
        token::transfer(cpi_context, amount)?;

        msg!("✓ Transfer completed securely via validated SPL Token program");
        Ok(())
    }

    /// ✅ SECURE: Vault withdrawal with proper program validation
    /// 
    /// Even when using PDA signers, we MUST validate the program we're invoking.
    /// The PDA authority is meaningless if we invoke a malicious program.
    pub fn withdraw_from_vault(
        ctx: Context<SecureWithdraw>,
        amount: u64,
    ) -> Result<()> {
        msg!("✓ Initiating secure vault withdrawal");
        
        // ✅ Program<'info, Token> ensures this is the real SPL Token program
        // Generate PDA signer seeds
        let vault_bump = ctx.bumps.vault;
        let seeds = &[
            b"vault".as_ref(),
            ctx.accounts.authority.key.as_ref(),
            &[vault_bump],
        ];
        let signer_seeds = &[&seeds[..]];

        // ✅ SECURE: Use Anchor's CPI helpers with PDA signing
        // The token program is validated, so we know our PDA authority
        // is being used with the legitimate SPL Token program
        let cpi_context = CpiContext::new_with_signer(
            ctx.accounts.token_program.to_account_info(),
            Transfer {
                from: ctx.accounts.vault_token_account.to_account_info(),
                to: ctx.accounts.user_token_account.to_account_info(),
                authority: ctx.accounts.vault.to_account_info(),
            },
            signer_seeds,
        );

        token::transfer(cpi_context, amount)?;

        msg!("✓ Vault withdrawal completed securely");
        Ok(())
    }

    /// ✅ SECURE: Additional example showing manual validation (when Anchor types aren't available)
    /// 
    /// Sometimes you need to invoke programs that don't have Anchor wrappers.
    /// In those cases, you MUST manually validate the program ID.
    pub fn manual_program_validation_example(
        ctx: Context<ManualValidation>,
    ) -> Result<()> {
        // ✅ PATTERN 1: Direct comparison with require_keys_eq!
        require_keys_eq!(
            ctx.accounts.token_program.key(),
            anchor_spl::token::ID,
            CustomError::InvalidTokenProgram
        );

        // ✅ PATTERN 2: Manual check with custom error
        if ctx.accounts.token_program.key() != anchor_spl::token::ID {
            return Err(CustomError::InvalidTokenProgram.into());
        }

        // ✅ Now we can safely use this program for CPI
        msg!("✓ Token program manually validated");
        
        Ok(())
    }
}

#[derive(Accounts)]
pub struct SecureTransfer<'info> {
    /// ✅ CRITICAL PROTECTION: Program<'info, Token> type
    /// 
    /// This is Anchor's most important security feature for CPI safety.
    /// It automatically validates that the account's key matches anchor_spl::token::ID
    /// 
    /// Under the hood, Anchor generates:
    /// ```
    /// if token_program.key() != anchor_spl::token::ID {
    ///     return Err(ProgramError::IncorrectProgramId);
    /// }
    /// ```
    /// 
    /// ATTACKER CANNOT:
    /// - Pass a different program ID
    /// - Bypass this check
    /// - Execute arbitrary code via this CPI
    pub token_program: Program<'info, Token>,
    
    /// ✅ Additional safety: Account<'info, TokenAccount> validates:
    /// - Account is owned by SPL Token program
    /// - Account data deserializes to TokenAccount struct
    /// - Account meets all SPL Token invariants
    #[account(mut)]
    pub from_token_account: Account<'info, TokenAccount>,
    
    #[account(mut)]
    pub to_token_account: Account<'info, TokenAccount>,
    
    pub authority: Signer<'info>,
}

#[derive(Accounts)]
pub struct SecureWithdraw<'info> {
    /// ✅ PDA validation with seeds and bump
    /// This ensures only our program can generate this authority
    #[account(
        mut,
        seeds = [b"vault", authority.key().as_ref()],
        bump,
    )]
    /// CHECK: Safe because we validate it's a PDA with our seeds
    pub vault: AccountInfo<'info>,
    
    /// ✅ Type-safe token account validation
    #[account(
        mut,
        associated_token::mint = mint,
        associated_token::authority = vault,
    )]
    pub vault_token_account: Account<'info, TokenAccount>,
    
    #[account(
        mut,
        associated_token::mint = mint,
        associated_token::authority = authority,
    )]
    pub user_token_account: Account<'info, TokenAccount>,
    
    pub authority: Signer<'info>,
    
    /// CHECK: Mint validation (could be any mint, but must be consistent)
    pub mint: AccountInfo<'info>,
    
    /// ✅ CRITICAL: Program type validation
    /// Without this, all the PDA and token account validation is useless
    /// if we invoke the wrong program
    pub token_program: Program<'info, Token>,
}

#[derive(Accounts)]
pub struct ManualValidation<'info> {
    /// ✅ Even though we use AccountInfo here, we MANUALLY validate it
    /// This pattern should only be used when Program<'info, T> isn't available
    /// CHECK: Manually validated in instruction
    pub token_program: AccountInfo<'info>,
}

#[error_code]
pub enum CustomError {
    #[msg("Invalid token program provided")]
    InvalidTokenProgram,
}

// ═══════════════════════════════════════════════════════════════════════════
// EDUCATIONAL NOTES: UNDERSTANDING THE PROTECTION
// ═══════════════════════════════════════════════════════════════════════════
//
// HOW Program<'info, Token> PROTECTS YOU:
//
// 1. COMPILE-TIME TYPE SAFETY
//    - You can't accidentally pass wrong account
//    - IDE/compiler catches mistakes before deployment
//    - Reduces human error
//
// 2. RUNTIME VALIDATION
//    - Anchor generates program ID check code
//    - Happens automatically before your instruction runs
//    - No way to bypass or forget
//
// 3. EXPLICIT INTENT
//    - Code clearly shows which program you expect
//    - Easy for auditors to verify
//    - Self-documenting security
//
// THE VALIDATION CHAIN:
//
// User sends transaction →
//   Solana runtime validates signatures ✓ →
//     Anchor deserializes accounts ✓ →
//       Program<'info, Token> validates program ID ✓ →
//         Your instruction executes ✓ →
//           CPI to verified program ✓
//
// If ANY step fails, entire transaction reverts.
//
// COMPARISON WITH VULNERABLE CODE:
//
// Vulnerable: AccountInfo<'info> → No validation → Any program accepted ✗
// Secure: Program<'info, Token> → Auto validation → Only SPL Token accepted ✓
//
// DEFENSE IN DEPTH:
//
// Even if you use Program<'info, Token>, ALSO consider:
// 1. Validating token accounts are owned by token program
// 2. Checking account discriminators match expected types
// 3. Verifying PDA derivations
// 4. Validating mint consistency across token accounts
//
// One protection layer is good. Multiple layers are better.
//
// WHEN TO USE EACH PATTERN:
//
// - Use Program<'info, T> when: Anchor wrapper exists for the program
// - Use manual validation when: No Anchor wrapper available
// - Use require_keys_eq! when: Simple program ID check needed
// - Use custom Account types when: Complex validation required
//
// COMMON MISTAKES TO AVOID:
//
// ✗ Using AccountInfo when Program<'info, T> is available
// ✗ Assuming CPI destination is safe without validation
// ✗ Validating accounts but not the program being invoked
// ✗ Using /// CHECK without actually checking in code
// ✗ Trusting program IDs from user input
//
// REMEMBER:
// In Solana, YOU are the security layer. The runtime provides primitives,
// but YOU must use them correctly. Program ID validation is YOUR responsibility.
