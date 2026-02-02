use anchor_lang::prelude::*;

declare_id!("9Q4FBqiCuWvTwsc4MNrC5PuVxKyNurhyyWpZ8zc9py2y");

#[program]
pub mod solana_security_examples {
    use super::*;

    pub fn initialize(ctx: Context<Initialize>) -> Result<()> {
        msg!("Greetings from: {:?}", ctx.program_id);
        Ok(())
    }
}

#[derive(Accounts)]
pub struct Initialize {}
