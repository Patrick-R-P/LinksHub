# LinksHub

Página de links no estilo "link na bio": cada usuário tem um perfil público com páginas, seções e links organizáveis, e contagem de cliques.

> 🚧 Em desenvolvimento: o schema do banco está pronto e a interface está sendo construída.

## Stack

- **Next.js** + **React** + **TypeScript**
- **Supabase** (Postgres, Auth, Storage e Row Level Security)
- **dnd-kit** para reordenar links com arrastar e soltar
- **Zod** para validação

## Banco de dados

A migration em `supabase/migrations` cria:

- `profiles` ligado ao `auth.users`, com username único e lista de nomes reservados
- páginas, seções e links do perfil
- registro de cliques
- políticas de RLS e bucket de storage

## Rodando localmente

```bash
npm install
npx supabase start
npx supabase db reset
npm run dev
```

Crie um `.env.local` com:

```
NEXT_PUBLIC_SUPABASE_URL=
NEXT_PUBLIC_SUPABASE_ANON_KEY=
```

A aplicação sobe em http://localhost:3000.
