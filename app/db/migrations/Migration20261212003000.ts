import { Migration } from '@mikro-orm/migrations';
import type { ColumnDefinitionBuilder } from 'kysely';

export class Migration20261212003000 extends Migration {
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
    const textType = isSqlite || isMicrosoft ? 'text' : 'text';

    await kysely.schema
      .createTable('turnstile_settings')
      .addColumn('id', idType, idColBuilder)
      .addColumn('enabled', boolType, (column) => column.notNull().defaultTo(isMicrosoft ? 0 : false))
      .addColumn('site_key', 'varchar(255)', (column) => column.notNull().defaultTo(''))
      .addColumn('secret_key', textType, (column) => column.notNull().defaultTo(''))
      .addColumn('updated_at', dateType, (column) => column.notNull())
      .execute();

    // Seed a single disabled row so password login stays unchanged until an admin enables Turnstile
    const seedKysely = this.getEntityManager().getKysely<{ turnstile_settings: never }>();
    await seedKysely
      .insertInto('turnstile_settings')
      .values({
        enabled: isMicrosoft ? 0 : false,
        site_key: '',
        secret_key: '',
        updated_at: new Date(),
      })
      .execute();
  }

  async down(): Promise<void> {
    const kysely = this.getEntityManager().getKysely();
    await kysely.schema.dropTable('turnstile_settings').execute();
  }
}
