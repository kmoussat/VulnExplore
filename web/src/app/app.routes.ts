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
