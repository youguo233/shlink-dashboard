import { Migration } from '@mikro-orm/migrations';
import type { ColumnDefinitionBuilder } from 'kysely';

export class Migration20261226120000 extends Migration {
  async up(): Promise<void> {
    const kysely = this.getEntityManager().getKysely();

    const driverName = this.getEntityManager().getDriver().constructor.name.toLowerCase();
    const isPostgres = driverName.includes('postgres');
    const isSqlite = driverName.includes('sqlite');
    const isMicrosoft = driverName.includes('mssql');

    const idType = isPostgres ? 'bigserial' : isSqlite ? 'integer' : 'bigint';
    const idColBuilder = (column: ColumnDefinitionBuilder) => {
      if (isPostgres) {
        return column.primaryKey();
      }
      if (isMicrosoft) {
        return column.identity().primaryKey();
      }
      return column.autoIncrement().primaryKey();
    };
    const dateType = isPostgres ? 'timestamp' : 'datetime';
    const boolType = isMicrosoft ? 'smallint' : 'boolean';

    await kysely.schema
      .createTable('link_password_rules')
      .addColumn('id', idType, idColBuilder)
      .addColumn('short_code', 'varchar(255)', (col) => col.notNull().unique())
      .addColumn('enabled', boolType, (col) => col.notNull().defaultTo(isMicrosoft ? 1 : true))
      .addColumn('password_hash', 'text', (col) => col.notNull())
      .addColumn('mode', 'varchar(32)', (col) => col.notNull().defaultTo('always'))
      .addColumn('condition_source', 'varchar(32)', (col) => col.notNull().defaultTo('none'))
      .addColumn('match_logic', 'varchar(16)', (col) => col.notNull().defaultTo('all'))
      .addColumn('conditions_json', 'text', (col) => col.notNull().defaultTo('[]'))
      .addColumn('shlink_rule_priority', 'integer')
      .addColumn('hint', 'varchar(255)', (col) => col.notNull().defaultTo(''))
      .addColumn('created_at', dateType, (col) => col.notNull())
      .addColumn('updated_at', dateType, (col) => col.notNull())
      .execute();

    await kysely.schema
      .createTable('link_gate_risk_state')
      .addColumn('id', idType, idColBuilder)
      .addColumn('scope_key', 'varchar(300)', (col) => col.notNull().unique())
      .addColumn('client_ip', 'varchar(64)', (col) => col.notNull())
      .addColumn('short_code', 'varchar(255)')
      .addColumn('fail_count', 'integer', (col) => col.notNull().defaultTo(0))
      .addColumn('window_started_at', dateType, (col) => col.notNull())
      .addColumn('locked_until', dateType)
      .addColumn('updated_at', dateType, (col) => col.notNull())
      .execute();

    await kysely.schema
      .createIndex('idx_link_gate_risk_state_client_ip')
      .on('link_gate_risk_state')
      .column('client_ip')
      .execute();
  }

  async down(): Promise<void> {
    const kysely = this.getEntityManager().getKysely();
    await kysely.schema.dropTable('link_gate_risk_state').execute();
    await kysely.schema.dropTable('link_password_rules').execute();
  }
}
