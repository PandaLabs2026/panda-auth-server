using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace PandaAuth.Server.Migrations
{
    /// <inheritdoc />
    public partial class AddAccountAudience : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<int>(
                name: "Audience",
                table: "panda_users",
                type: "integer",
                nullable: false,
                defaultValue: 0);

            migrationBuilder.AddCheckConstraint(
                name: "CK_panda_users_audience",
                table: "panda_users",
                sql: "\"Audience\" IN (0, 1)");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.Sql("""
                SET LOCAL lock_timeout = '5s';
                LOCK TABLE public.panda_users IN ACCESS EXCLUSIVE MODE;

                DO $guard$
                BEGIN
                    IF EXISTS (SELECT 1 FROM public.panda_users WHERE "Audience" = 1) THEN
                        RAISE EXCEPTION USING ERRCODE = '23514',
                            MESSAGE = 'Cannot remove account audience while public accounts exist.';
                    END IF;
                END
                $guard$;
                """);

            migrationBuilder.DropCheckConstraint(
                name: "CK_panda_users_audience",
                table: "panda_users");

            migrationBuilder.DropColumn(
                name: "Audience",
                table: "panda_users");
        }
    }
}
