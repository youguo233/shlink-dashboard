import { Migration } from '@mikro-orm/migrations';
import type { ColumnDefinitionBuilder } from 'kysely';

export class Migration20261209140000 extends Migration {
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
    const fkType = isSqlite ? 'integer' : 'bigint';
    const dateType = isPostgres ? 'timestamp' : 'datetime';
    const jsonType = isMicrosoft ? 'text' : 'json';
    const textType = isSqlite || isMicrosoft ? 'text' : 'text';

    await kysely.schema
      .createTable('webauthn_credentials')
      .addColumn('id', idType, idColBuilder)
      .addColumn('public_id', 'varchar(255)', (column) => column.notNull().unique())
      .addColumn('credential_id', 'varchar(512)', (column) => column.notNull().unique())
      .addColumn('public_key', textType, (column) => column.notNull())
      .addColumn('counter', 'bigint', (column) => column.notNull())
      .addColumn('transports', jsonType)
      .addColumn('name', 'varchar(255)', (column) => column.notNull())
      .addColumn('created_at', dateType, (column) => column.notNull())
      .addColumn('last_used_at', dateType)
      .addColumn('user_id', fkType, (column) => column.notNull())
      .addForeignKeyConstraint('FK_webauthn_credentials_user', ['user_id'], 'users', ['id'], (constraint) =>
        constraint.onDelete('cascade'),
      )
      .execute();
  }

  async down(): Promise<void> {
    const kysely = this.getEntityManager().getKysely();
    await kysely.schema.dropTable('webauthn_credentials').execute();
  }
}
