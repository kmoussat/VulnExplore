import { Routes } from '@angular/router';
import { Home } from './home/home';
import { KevTable } from './kev-table/kev-table';

export const routes: Routes = [
  { path: '', component: Home, title: 'VulnExplore: which known exploited vulnerabilities matter to you' },
  { path: 'exploited', component: KevTable, title: 'Known exploited vulnerabilities | VulnExplore' },
  {
    path: 'cve/:id',
    loadComponent: () => import('./cve-detail/cve-detail').then((m) => m.CveDetail),
  },
  {
    path: 'recent',
    loadComponent: () => import('./recent/recent').then((m) => m.Recent),
    title: 'Recent CVEs | VulnExplore',
  },
  {
    path: 'recent/:id',
    loadComponent: () => import('./recent/recent-detail').then((m) => m.RecentDetail),
  },
  {
    path: 'my-stack',
    loadComponent: () => import('./my-stack/my-stack').then((m) => m.MyStack),
    title: 'My stack | VulnExplore',
  },
  {
    path: 'trends',
    loadComponent: () => import('./trends/trends').then((m) => m.Trends),
    title: 'Trends | VulnExplore',
  },
  { path: 'settings', loadComponent: () => import('./settings/settings').then((m) => m.Settings), title: 'Settings | VulnExplore' },
  { path: 'check', loadComponent: () => import('./check/check').then((m) => m.Check), title: 'Quick version check | VulnExplore' },
  { path: 'product/:vendor/:product', loadComponent: () => import('./product/product').then((m) => m.Product) },
  { path: 'watchlist', loadComponent: () => import('./watchlist/watchlist').then((m) => m.Watchlist), title: 'Watchlist | VulnExplore' },
  { path: 'changelog', loadComponent: () => import('./changelog/changelog').then((m) => m.Changelog), title: 'Changelog | VulnExplore' },
  { path: 'accessibility', loadComponent: () => import('./accessibility/accessibility').then((m) => m.Accessibility), title: 'Accessibility statement | VulnExplore' },
  { path: 'vendor/:id', loadComponent: () => import('./vendor/vendor').then((m) => m.Vendor) },
  { path: 'vendors', loadComponent: () => import('./vendors/vendors').then((m) => m.Vendors), title: 'Vendors | VulnExplore' },
  { path: 'digest', loadComponent: () => import('./digest/digest').then((m) => m.Digest), title: 'Weekly digest | VulnExplore' },
  { path: 'cwe/:id', loadComponent: () => import('./cwe/cwe').then((m) => m.Cwe) },
  { path: 'compare', loadComponent: () => import('./compare/compare').then((m) => m.Compare), title: 'Compare two CVEs | VulnExplore' },
  { path: 'status', loadComponent: () => import('./status/status').then((m) => m.Status), title: 'Data status | VulnExplore' },
  { path: 'scoreboard', loadComponent: () => import('./scoreboard/scoreboard').then((m) => m.Scoreboard), title: 'How good are the estimates? | VulnExplore' },
  {
    path: 'about',
    loadComponent: () => import('./about/about').then((m) => m.About),
    title: 'About and methodology | VulnExplore',
  },
  {
    path: '**',
    loadComponent: () => import('./not-found/not-found').then((m) => m.NotFound),
    title: 'Page not found | VulnExplore',
  },
];
