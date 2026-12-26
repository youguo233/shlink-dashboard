import { Migration } from '@mikro-orm/migrations';
import type { ColumnDefinitionBuilder } from 'kysely';

export class Migration20261226143000 extends Migration {
  async up(): Promise<void> {
    const kysely = this.getEntityManager().getKysely();
    const driverName = this.getEntityManager().getDriver().constructor.name.toLowerCase();
    const isPostgres = driverName.includes('postgres');
    const isSqlite = driverName.includes('sqlite');
    const isMicrosoft = driverName.includes('mssql');

    const idType = isPostgres ? 'bigserial' : isSqlite ? 'integer' : 'bigint';
    const idColBuilder = (column: ColumnDefinitionBuilder) => {
      if (isPostgres) return column.primaryKey();
      if (isMicrosoft) return column.identity().primaryKey();
      return column.autoIncrement().primaryKey();
    };
    const dateType = isPostgres ? 'timestamp' : 'datetime';

    await kysely.schema
      .createTable('link_gate_ip_whitelist')
      .addColumn('id', idType, idColBuilder)
      .addColumn('cidr', 'varchar(64)', (col) => col.notNull().unique())
      .addColumn('note', 'varchar(255)', (col) => col.notNull().defaultTo(''))
      .addColumn('created_at', dateType, (col) => col.notNull())
      .execute();

    await kysely.schema
      .createTable('link_gate_bypass_tokens')
      .addColumn('id', idType, idColBuilder)
      .addColumn('token_hash', 'varchar(64)', (col) => col.notNull().unique())
      .addColumn('token_prefix', 'varchar(12)', (col) => col.notNull().defaultTo(''))
      .addColumn('label', 'varchar(255)', (col) => col.notNull().defaultTo(''))
      .addColumn('created_at', dateType, (col) => col.notNull())
      .execute();

    await kysely.schema
      .createTable('link_gate_temp_whitelist')
      .addColumn('id', idType, idColBuilder)
      .addColumn('scope_key', 'varchar(320)', (col) => col.notNull().unique())
      .addColumn('client_ip', 'varchar(64)', (col) => col.notNull())
      .addColumn('short_code', 'varchar(255)')
      .addColumn('expires_at', dateType, (col) => col.notNull())
      .addColumn('created_at', dateType, (col) => col.notNull())
      .execute();
  }

  async down(): Promise<void> {
    const kysely = this.getEntityManager().getKysely();
    await kysely.schema.dropTable('link_gate_temp_whitelist').execute();
    await kysely.schema.dropTable('link_gate_bypass_tokens').execute();
    await kysely.schema.dropTable('link_gate_ip_whitelist').execute();
  }
}
