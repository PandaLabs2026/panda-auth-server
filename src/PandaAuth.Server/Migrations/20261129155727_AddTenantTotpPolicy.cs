using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace PandaAuth.Server.Migrations
{
    /// <inheritdoc />
    public partial class AddTenantTotpPolicy : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "panda_tenant_totp_policy",
                columns: table => new
                {
                    Id = table.Column<int>(type: "integer", nullable: false),
                    Tenant = table.Column<string>(type: "character varying(5)", maxLength: 5, nullable: true),
                    Mode = table.Column<int>(type: "integer", nullable: false),
                    Revision = table.Column<long>(type: "bigint", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_panda_tenant_totp_policy", x => x.Id);
                    table.CheckConstraint("CK_tenant_totp_singleton", " \"Id\" = 1 ");
                    table.CheckConstraint("CK_tenant_totp_state", "(\"Mode\" = 0 AND \"Tenant\" IS NULL AND \"Revision\" = 0)\nOR (\"Mode\" IN (1, 2) AND \"Tenant\" IS NOT NULL AND length(\"Tenant\") = 5\n    AND \"Tenant\" ~ '^t[0-9]{4}$' AND \"Revision\" > 0)");
                });

            migrationBuilder.InsertData(
                table: "panda_tenant_totp_policy",
                columns: new[] { "Id", "Mode", "Revision", "Tenant" },
                values: new object[] { 1, 0, 0L, null });
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.Sql("""
                LOCK TABLE panda_tenant_totp_policy IN ACCESS EXCLUSIVE MODE;
                DO $$
                BEGIN
                    IF EXISTS (SELECT 1 FROM panda_tenant_totp_policy WHERE "Mode" <> 0) THEN
                        RAISE EXCEPTION 'An active tenant TOTP policy cannot be removed by migration rollback.';
                    END IF;
                END $$;
                """);
            migrationBuilder.DropTable(
                name: "panda_tenant_totp_policy");
        }
    }
}
