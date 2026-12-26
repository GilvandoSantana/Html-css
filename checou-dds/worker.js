// Checou? | amostra de 30 DDS. A página e o PDF são arquivos estáticos; aqui só entra o formulário.
const PDF = '/30-dds-checou.pdf';
const ORIGENS = ['instagram', 'tiktok', 'youtube', 'gescon'];

export function validar(form) {
  const v = (k) => String(form.get(k) ?? '').trim();
  const nome = v('nome').replace(/\s+/g, ' ');
  const email = v('email').toLowerCase();
  if (!nome || nome.length > 80) return { erro: 'Preencha o seu nome.' };
  if (email.length > 160 || !/^[^\s@<>"']+@[^\s@<>"']+\.[^\s@<>"']{2,}$/.test(email)) return { erro: 'Confira o e-mail.' };
  const de = v('origem').toLowerCase();
  return { nome, email, novidades: form.get('novidades') ? 1 : 0, origem: ORIGENS.includes(de) ? de : 'direto', robo: v('site') !== '' };
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (url.pathname !== '/baixar') return new Response('Página não encontrada', { status: 404 });
    if (req.method !== 'POST') return Response.redirect(url.origin + '/', 303);
    const json = (req.headers.get('accept') || '').includes('application/json');
    const fim = (status, erro) => json
      ? Response.json(erro ? { erro } : { ok: true }, { status, headers: { 'cache-control': 'no-store' } })
      : erro ? new Response(erro, { status, headers: { 'content-type': 'text/plain; charset=utf-8' } }) : Response.redirect(url.origin + PDF, 303);

    const origem = req.headers.get('origin');
    if (origem && origem !== url.origin) return fim(403, 'Envie pelo formulário da página.');
    if (Number(req.headers.get('content-length') || 0) > 4000) return fim(413, 'Dados grandes demais.');
    if (env.LIMITE) {
      const { success } = await env.LIMITE.limit({ key: req.headers.get('cf-connecting-ip') || 'x' });
      if (!success) return fim(429, 'Muitas tentativas. Espere um minuto.');
    }
    let form;
    try { form = await req.formData(); } catch { return fim(400, 'Não consegui ler o formulário.'); }
    const d = validar(form);
    if (d.erro) return fim(400, d.erro);
    if (d.robo) return fim(200);
    try {
      await env.DB.prepare(`INSERT INTO contatos (email, nome, novidades, origem) VALUES (?, ?, ?, ?)
        ON CONFLICT(email) DO UPDATE SET downloads = downloads + 1, ultimo_em = datetime('now'), novidades = max(novidades, excluded.novidades)`)
        .bind(d.email, d.nome, d.novidades, d.origem).run();
    } catch (e) {
      console.error('contato não gravado', e.message);
      return fim(500, 'Não deu certo agora. Tente de novo em instantes.');
    }
    return fim(200);
  },
};
