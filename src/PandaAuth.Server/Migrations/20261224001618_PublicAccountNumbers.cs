using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace PandaAuth.Server.Migrations
{
    /// <inheritdoc />
    public partial class PublicAccountNumbers : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "panda_public_account_numbers",
                columns: table => new
                {
                    UserId = table.Column<string>(type: "text", nullable: false),
                    Number = table.Column<Guid>(type: "uuid", nullable: false, defaultValueSql: "gen_random_uuid()")
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_panda_public_account_numbers", x => x.UserId);
                    table.ForeignKey(
                        name: "FK_panda_public_account_numbers_panda_users_UserId",
                        column: x => x.UserId,
                        principalTable: "panda_users",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateIndex(
                name: "IX_panda_public_account_numbers_Number",
                table: "panda_public_account_numbers",
                column: "Number",
                unique: true);

            migrationBuilder.Sql("""
                INSERT INTO public.panda_public_account_numbers ("UserId")
                SELECT "Id" FROM public.panda_users WHERE "Audience" = 1;

                CREATE FUNCTION public.assign_public_account_number() RETURNS trigger
                LANGUAGE plpgsql
                AS $body$
                BEGIN
                    IF TG_OP = 'UPDATE' THEN
                        IF NEW."Audience" = OLD."Audience" THEN
                            RETURN NEW;
                        END IF;
                    END IF;
                    INSERT INTO public.panda_public_account_numbers ("UserId")
                    VALUES (NEW."Id") ON CONFLICT ("UserId") DO NOTHING;
                    RETURN NEW;
                END;
                $body$;

                CREATE TRIGGER assign_public_account_number
                    AFTER INSERT OR UPDATE OF "Audience" ON public.panda_users
                    FOR EACH ROW WHEN (NEW."Audience" = 1)
                    EXECUTE FUNCTION public.assign_public_account_number();
                """);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.Sql("""
                DROP TRIGGER assign_public_account_number ON public.panda_users;
                DROP FUNCTION public.assign_public_account_number();
                """);

            migrationBuilder.DropTable(
                name: "panda_public_account_numbers");
        }
    }
}
