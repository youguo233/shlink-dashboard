import { Migration } from '@mikro-orm/migrations';

export class Migration20261226190000 extends Migration {
  async up(): Promise<void> {
    this.addSql(
      'alter table "link_gate_temp_whitelist" add column if not exists "remaining_attempts" integer not null default 3;',
    );
    this.addSql(
      'alter table "link_gate_temp_whitelist" add column if not exists "unlock_id" varchar(64) null;',
    );
  }

  async down(): Promise<void> {
    this.addSql('alter table "link_gate_temp_whitelist" drop column if exists "unlock_id";');
    this.addSql('alter table "link_gate_temp_whitelist" drop column if exists "remaining_attempts";');
  }
}
