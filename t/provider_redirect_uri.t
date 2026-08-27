use Mojo::Base -strict;
use Mojolicious;
use Mojo::URL;
use Test::Mojo;
use Test::More;

my $app = Mojolicious->new;
$app->plugin(
  OAuth2 => {
    ua => $app->ua,
    providers => {
      test => {
        authorize_url => '/oauth/authorize',
        key           => 'fake_key',
        redirect_uri  => '/configured-callback',
        secret        => 'fake_secret',
        token_url     => '/oauth/token',
      },
    },
  },
);

$app->routes->get('/oauth/authorize' => sub {
  my $c = shift;
  my $return = Mojo::URL->new($c->param('redirect_uri'));
  $return->query->append(code => 'fake_code');
  $c->redirect_to($return);
});

$app->routes->post('/oauth/token' => sub {
  my $c = shift;
  return $c->render(text => 'unexpected redirect URI', status => 400)
    unless $c->param('redirect_uri') eq '/configured-callback';
  $c->render(json => {access_token => 'fake_token'});
});

$app->routes->get('/start' => sub {
  my $c = shift;
  return $c->oauth2->get_token_p('test')->then(sub {
    return $c->render(text => 'unexpected token') if shift;
  });
});

$app->routes->get('/configured-callback' => sub {
  my $c = shift;
  return $c->oauth2->get_token_p('test')->then(sub {
    my $token = shift;
    $c->render(text => "Token $token->{access_token}");
  });
});

my $t = Test::Mojo->new($app);
$app->ua->server($t->ua->server);

$t->get_ok('/start')->status_is(302);
my $authorize_url = Mojo::URL->new($t->tx->res->headers->location);
is $authorize_url->query->param('redirect_uri'), '/configured-callback',
  'authorization uses the configured provider redirect URI';

$t->get_ok($authorize_url)->status_is(302);
my $callback_url = Mojo::URL->new($t->tx->res->headers->location);
is $callback_url->path, '/configured-callback', 'provider returns to the configured callback';

$t->get_ok($callback_url)->status_is(200)->content_is('Token fake_token');

done_testing;
