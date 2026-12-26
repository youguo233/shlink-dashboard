import { Migration } from '@mikro-orm/migrations';
import type { ColumnDefinitionBuilder } from 'kysely';

export class Migration20261226180000 extends Migration {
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
      .createTable('link_redirect_rule_passwords')
      .addColumn('id', idType, idColBuilder)
      .addColumn('short_code', 'varchar(255)', (col) => col.notNull())
      .addColumn('rule_priority', 'integer', (col) => col.notNull())
      .addColumn('action', 'varchar(32)', (col) => col.notNull().defaultTo('require_password'))
      .addColumn('password_hash', 'text')
      .addColumn('hint', 'varchar(255)')
      .addColumn('enabled', 'boolean', (col) => col.notNull().defaultTo(true))
      .addColumn('updated_at', dateType, (col) => col.notNull())
      .addUniqueConstraint('uq_link_redirect_rule_passwords_code_priority', ['short_code', 'rule_priority'])
      .execute();
  }

  async down(): Promise<void> {
    const kysely = this.getEntityManager().getKysely();
    await kysely.schema.dropTable('link_redirect_rule_passwords').execute();
  }
}
