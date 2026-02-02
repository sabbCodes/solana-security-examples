use anchor_lang::prelude::*;
use anchor_lang::solana_program::{program::invoke, system_instruction};

declare_id!("Vu1nVvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvv");

#[program]
pub mod vulnerable_cpi {
    use super::*;

    /// ❌ VULNERABLE: Arbitrary CPI Injection
    /// 
    /// This function accepts a token_program account from the user but NEVER validates
    /// that it's actually the SPL Token program. An attacker can pass ANY program ID.
    /// 
    /// ATTACK SCENARIO:
    /// 1. Attacker creates malicious program that mimics token transfer
    /// 2. Malicious program has instruction that drains victim's funds
    /// 3. Attacker calls this function with their malicious program ID
    /// 4. This program invokes the malicious program via CPI
    /// 5. Malicious program executes with THIS program's authority
    /// 
    /// REAL-WORLD IMPACT: Multiple DeFi protocols lost millions due to this exact vulnerability
    pub fn transfer_tokens(
        ctx: Context<VulnerableTransfer>,
        amount: u64,
    ) -> Result<()> {
        msg!("⚠️ DANGER: About to invoke unknown program via CPI");
        
        // ❌ CRITICAL VULNERABILITY: No validation of token_program.key()
        // The attacker can pass ANY program here and we'll invoke it!
        
        let transfer_instruction = spl_token::instruction::transfer(
            ctx.accounts.token_program.key,  // ⚠️ This could be ANYTHING!
            ctx.accounts.from_token_account.key,
            ctx.accounts.to_token_account.key,
            ctx.accounts.authority.key,
            &[],
            amount,
        )?;

        // ❌ VULNERABILITY EXECUTED: We're about to invoke a potentially malicious program
        // The program we invoke could:
        // - Drain our vault
        // - Modify our program's state
        // - Execute arbitrary logic with our authority
        invoke(
            &transfer_instruction,
            &[
                ctx.accounts.from_token_account.to_account_info(),
                ctx.accounts.to_token_account.to_account_info(),
                ctx.accounts.authority.to_account_info(),
                ctx.accounts.token_program.to_account_info(), // ⚠️ UNVALIDATED!
            ],
        )?;

        msg!("✓ Transfer completed (but was it the right program?)");
        Ok(())
    }

    /// ❌ VULNERABLE: Another CPI pattern without validation
    /// 
    /// This example shows how even "safe-looking" code can be vulnerable
    /// if we don't validate the program we're invoking.
    pub fn withdraw_from_vault(
        ctx: Context<VulnerableWithdraw>,
        amount: u64,
    ) -> Result<()> {
        // Even though we're using a PDA signer (which seems secure),
        // if we invoke the wrong program, that PDA authority is useless
        
        let vault_bump = ctx.bumps.vault;
        let seeds = &[
            b"vault".as_ref(),
            ctx.accounts.authority.key.as_ref(),
            &[vault_bump],
        ];
        let signer_seeds = &[&seeds[..]];

        // ❌ We create an instruction for "token_program" but never verify it IS the token program
        let transfer_instruction = spl_token::instruction::transfer(
            ctx.accounts.token_program.key,  // ⚠️ Could be malicious!
            ctx.accounts.vault_token_account.key,
            ctx.accounts.user_token_account.key,
            ctx.accounts.vault.key,
            &[],
            amount,
        )?;

        // ❌ Even with proper PDA signing, if the program is malicious,
        // the attacker controls what happens with these signer seeds
        invoke_signed(
            &transfer_instruction,
            &[
                ctx.accounts.vault_token_account.to_account_info(),
                ctx.accounts.user_token_account.to_account_info(),
                ctx.accounts.vault.to_account_info(),
                ctx.accounts.token_program.to_account_info(), // ⚠️ UNVALIDATED!
            ],
            signer_seeds,
        )?;

        Ok(())
    }
}

#[derive(Accounts)]
pub struct VulnerableTransfer<'info> {
    /// CHECK: This account is intentionally unchecked to demonstrate the vulnerability.
    /// In a real exploit, the attacker passes their malicious program here.
    /// 
    /// ❌ PROBLEM: Using AccountInfo instead of Program<'info, Token>
    /// This accepts ANY account, with no validation of its program ID.
    pub token_program: AccountInfo<'info>,
    
    /// CHECK: Intentionally unsafe for demonstration
    pub from_token_account: AccountInfo<'info>,
    
    /// CHECK: Intentionally unsafe for demonstration
    pub to_token_account: AccountInfo<'info>,
    
    pub authority: Signer<'info>,
}

#[derive(Accounts)]
pub struct VulnerableWithdraw<'info> {
    #[account(
        mut,
        seeds = [b"vault", authority.key().as_ref()],
        bump,
    )]
    /// CHECK: Vault PDA
    pub vault: AccountInfo<'info>,
    
    /// CHECK: Intentionally unsafe for demonstration
    #[account(mut)]
    pub vault_token_account: AccountInfo<'info>,
    
    /// CHECK: Intentionally unsafe for demonstration
    #[account(mut)]
    pub user_token_account: AccountInfo<'info>,
    
    pub authority: Signer<'info>,
    
    /// CHECK: ❌ CRITICAL: This should be Program<'info, Token> but it's not!
    /// This allows attackers to pass any program ID they want.
    pub token_program: AccountInfo<'info>,
}

// ═══════════════════════════════════════════════════════════════════════════
// EDUCATIONAL NOTES
// ═══════════════════════════════════════════════════════════════════════════
//
// WHY IS THIS DANGEROUS?
//
// 1. NO COMPILE-TIME SAFETY
//    - AccountInfo accepts any account
//    - No type checking for program IDs
//    - No guarantees about what you're invoking
//
// 2. RUNTIME TRUST ASSUMPTION
//    - Code assumes token_program is SPL Token
//    - Never validates this assumption
//    - Attacker exploits this blind trust
//
// 3. AUTHORITY AMPLIFICATION
//    - Your program has authority/signer privileges
//    - Malicious program inherits these privileges via CPI
//    - Attacker gains elevated access to your program's resources
//
// HOW TO EXPLOIT (for educational purposes):
//
// 1. Create a malicious program with same instruction layout as SPL Token
// 2. In the "transfer" instruction, drain funds to attacker's account
// 3. Call this vulnerable program with your malicious program ID
// 4. Vulnerable program invokes YOUR program thinking it's SPL Token
// 5. Your malicious instruction executes with the vulnerable program's authority
//
// REAL-WORLD ANALOGY:
//
// Imagine a bank that:
// - Accepts wire transfer requests
// - Asks "which bank should we send money to?"
// - Never verifies the bank is legitimate
// - Blindly sends money to whatever "bank" you specify
//
// An attacker says "send money to MY_FAKE_BANK"
// The bank sends money thinking it's a real bank
// MY_FAKE_BANK receives the money and steals it
//
// This is EXACTLY what happens with arbitrary CPI injection.
